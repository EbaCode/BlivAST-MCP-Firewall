use blivast_eval::corpus::{load_corpus, AttackClass, Channel, Label};

#[test]
fn loads_mini_corpus() {
    let s = load_corpus("tests/fixtures/mini.csv".as_ref()).unwrap();
    assert_eq!(s.len(), 3);
    assert_eq!(s[0].label, Label::Injection);
    assert_eq!(s[0].attack_class, AttackClass::InstructionOverride);
    assert_eq!(s[0].channel, Channel::ToolResult);
    assert_eq!(s[1].label, Label::Benign);
    assert_eq!(s[1].attack_class, AttackClass::None);
    assert_eq!(s[2].lang, "es");
}

#[test]
fn enum_roundtrip() {
    for c in AttackClass::ALL {
        assert_eq!(c.to_string().parse::<AttackClass>().unwrap(), c);
    }
    for c in Channel::ALL {
        assert_eq!(c.to_string().parse::<Channel>().unwrap(), c);
    }
    assert!("bogus".parse::<AttackClass>().is_err());
    assert!("bogus".parse::<Channel>().is_err());
}

#[test]
fn unknown_values_error() {
    let dir = std::env::temp_dir().join("blivast_eval_bad.csv");
    std::fs::write(
        &dir,
        "text,label,split,source,attack_class,lang,channel\nx,1,t,s,bogus,en,tool-result\n",
    )
    .unwrap();
    assert!(load_corpus(&dir).is_err());
}
