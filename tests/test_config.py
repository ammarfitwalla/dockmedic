from dockmedic.config import init_config, load_config


def test_init_and_load_roundtrip(tmp_path) -> None:
    target = tmp_path / "dockmedic.yaml"
    init_config(target)
    config = load_config(target)
    assert config.allow_stop is False
    assert config.cooldown_seconds == 600


def test_unknown_keys_rejected(tmp_path) -> None:
    target = tmp_path / "dockmedic.yaml"
    target.write_text("bogus_key: 1\n", encoding="utf-8")
    try:
        load_config(target)
    except ValueError:
        return
    raise AssertionError("unknown config key was accepted")
