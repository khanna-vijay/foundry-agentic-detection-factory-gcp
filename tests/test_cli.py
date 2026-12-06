from foundry.cli import main


def test_onboard_prints_gate_report(capsys):
    assert main(["--lines", "400", "onboard", "src-vpn-02"]) == 0
    out = capsys.readouterr().out
    assert "parser P-src-vpn-02-a1: FAIL" in out and "critic:" in out
    assert "-> parser P-src-vpn-02-v1: TESTS_PASSED" in out
    assert "benign_alert_rate" in out and "E1 field extraction" in out


def test_impact_command_lists_dependent_detections(capsys):
    assert main(["--lines", "400", "impact", "src-fw-03", "src_ip"]) == 0
    out = capsys.readouterr().out
    for det in ("D-fw-03-t1046", "D-fw-03-t1071", "D-fw-03-t1110"):
        assert det in out.split("Q1 impact")[1]
