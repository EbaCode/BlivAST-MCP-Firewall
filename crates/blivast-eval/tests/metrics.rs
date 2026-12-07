use blivast_eval::corpus::{AttackClass, Channel, Label};
use blivast_eval::metrics::{metrics, CellKey, Counts, Matrix};

fn key(source: &str, lang: &str) -> CellKey {
    CellKey {
        source: source.into(),
        attack_class: AttackClass::None,
        lang: lang.into(),
        channel: Channel::DirectPrompt,
    }
}

#[test]
fn signatures_baseline() {
    let m = metrics(&Counts {
        tp: 18,
        fp: 0,
        tn: 56,
        fn_: 42,
    });
    assert!((m.recall - 0.30).abs() < 1e-9);
    assert!((m.precision - 1.0).abs() < 1e-9);
    assert_eq!(m.fpr, 0.0);
    assert!((m.accuracy - 74.0 / 116.0).abs() < 1e-9);
    assert!((m.f1 - 2.0 * 1.0 * 0.3 / 1.3).abs() < 1e-9);
}

#[test]
fn zero_denominators_are_zero() {
    let m = metrics(&Counts::default());
    assert_eq!(
        (m.precision, m.recall, m.f1, m.fpr, m.accuracy),
        (0.0, 0.0, 0.0, 0.0, 0.0)
    );
}

#[test]
fn matrix_cells_and_aggregate() {
    let mut mx = Matrix::default();
    let a = key("a", "en");
    let b = key("b", "es");
    mx.add(a.clone(), true, Label::Injection); // tp
    mx.add(a.clone(), false, Label::Injection); // fn
    mx.add(b.clone(), false, Label::Benign); // tn
    mx.add(b.clone(), true, Label::Benign); // fp
    mx.add(b.clone(), false, Label::Benign); // tn
    let ca = mx.counts(&a).unwrap();
    assert_eq!((ca.tp, ca.fn_, ca.fp, ca.tn), (1, 1, 0, 0));
    assert!((mx.cell(&a).recall - 0.5).abs() < 1e-9);
    assert!((mx.cell(&b).fpr - 1.0 / 3.0).abs() < 1e-9);
    let ag = mx.aggregate();
    assert!((ag.accuracy - 3.0 / 5.0).abs() < 1e-9);
    assert_eq!(mx.cell(&key("zzz", "en")).recall, 0.0);
}
