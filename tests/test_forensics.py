from engine import analyze_url, analyze_email

def test_typosquatting_detection():
    score, findings, mitre, _ = analyze_url("http://secure-hdfcbank-kyc.xyz")
    assert score >= 60
    assert any("Typosquatting" in f or "Brand impersonation" in f for f in findings)

def test_homograph_detection():
    score, findings, mitre, _ = analyze_url("https://xn--pple-43d.com")
    assert score >= 50
    assert "T1036.005 - Match Legitimate Name or Location" in mitre

def test_email_spoofing_detection():
    sample = "From: Bank <alert@sbi.co.in>\nReply-To: hacker@evil.tk\nAuthentication-Results: spf=fail dmarc=fail"
    score, findings, _, _ = analyze_email(sample)
    assert score >= 75
    assert any("Header mismatch" in f for f in findings)

def test_clean_domain():
    score, _, _, _ = analyze_url("https://github.com")
    assert score < 25
