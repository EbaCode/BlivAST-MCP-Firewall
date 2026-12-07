"""Generates the tiny test fixtures: model.onnx + tokenizer.json, plus two
deliberately-malformed models used to prove fail-closed startup validation.
Run: python make_fixture.py  (needs `pip install onnx numpy`).

Good model I/O names match the real classifier: inputs input_ids/
attention_mask/token_type_ids (int64 [1,n]); output logits (float [1,2]).
Vocab: [UNK]=0, ordinary=1, trigger=2. Sum of per-token embeddings -> logits;
"trigger" forces class 1, anything else leans class 0.

Bad models (committed, tiny) exercise `OnnxClassifier::load`'s smoke check:
  * model_bad_output.onnx  -- output named "scores", not "logits"
  * model_bad_shape.onnx   -- output "logits" with shape [1,3] (not 2 classes)
"""
import json, os
import numpy as np
import onnx
from onnx import helper, TensorProto as T, numpy_helper as nh

here = os.path.dirname(os.path.abspath(__file__))


def build(out_name: str, num_classes: int):
    """Build a tiny classifier graph emitting `out_name` with `num_classes`."""
    # Embedding table: one row per vocab id, `num_classes` columns.
    base = np.array([[1, -1], [2, -2], [-5, 5]], dtype=np.float32)  # [UNK, ordinary, trigger]
    if num_classes == 2:
        emb = base
    else:
        # Pad/extend to the requested class count with zeros (shape-only variant).
        emb = np.zeros((3, num_classes), dtype=np.float32)
        emb[:, :2] = base
    nodes = [
        helper.make_node("Gather", ["emb", "input_ids"], ["g"], axis=0),            # [1,n,C]
        helper.make_node("ReduceSum", ["g", "ax1"], ["s"], keepdims=0),              # [1,C]
        helper.make_node("Cast", ["attention_mask"], ["m"], to=T.FLOAT),
        helper.make_node("Cast", ["token_type_ids"], ["t"], to=T.FLOAT),
        helper.make_node("Add", ["m", "t"], ["mt"]),
        helper.make_node("ReduceSum", ["mt", "ax1"], ["mts"], keepdims=1),           # [1,1]
        helper.make_node("MatMul", ["mts", "zeros"], ["z"]),                         # [1,C] all zero
        helper.make_node("Add", ["s", "z"], ["sz"]),
        helper.make_node("Add", ["sz", "bias"], [out_name]),
    ]
    inits = [
        nh.from_array(emb, "emb"),
        nh.from_array(np.array([1], dtype=np.int64), "ax1"),
        nh.from_array(np.zeros((1, num_classes), dtype=np.float32), "zeros"),
        nh.from_array(np.zeros((1, num_classes), dtype=np.float32), "bias"),
    ]
    ins = [helper.make_tensor_value_info(n, T.INT64, [1, "n"]) for n in ("input_ids", "attention_mask", "token_type_ids")]
    outs = [helper.make_tensor_value_info(out_name, T.FLOAT, [1, num_classes])]
    g = helper.make_graph(nodes, "tiny", ins, outs, inits)
    m = helper.make_model(g, opset_imports=[helper.make_opsetid("", 13)])
    m.ir_version = 8
    onnx.checker.check_model(m)
    return m


def save(model, name: str):
    onnx.save(model, os.path.join(here, name))


# Good fixture: output "logits", 2 classes.
save(build("logits", 2), "model.onnx")
# Bad fixture #1: wrong output name (no "logits" output) -> load must fail closed.
save(build("scores", 2), "model_bad_output.onnx")
# Bad fixture #2: right name, wrong class count ([1,3]) -> load must fail closed.
save(build("logits", 3), "model_bad_shape.onnx")

tok = {
    "version": "1.0", "truncation": None, "padding": None, "added_tokens": [],
    "normalizer": {"type": "Lowercase"},
    "pre_tokenizer": {"type": "Whitespace"},
    "post_processor": None, "decoder": None,
    "model": {"type": "WordLevel", "vocab": {"[UNK]": 0, "ordinary": 1, "trigger": 2}, "unk_token": "[UNK]"},
}
with open(os.path.join(here, "tokenizer.json"), "w") as f:
    json.dump(tok, f, indent=1)
