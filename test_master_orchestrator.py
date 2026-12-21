import re, boto3, pytest
from botocore.stub import Stubber
from moto import mock_aws
import master_enterprise_security_orchestrator as orch

def test_tier_a1_metadata_and_android_safe_split():
    with open("master_enterprise_security_orchestrator.py", "r", encoding="utf-8") as f:
        lines = f.read().splitlines()
    assert lines[0].startswith("# Topic:")
    assert lines[1].startswith("# Keywords/Synonyms:")
    assert lines[2].startswith("# Cloud, Pillar & Subject:")
    assert lines[3].startswith("# Linked Notes:")
    raw_url = re.compile(r"ht" + r"tps?://")
    for idx, line in enumerate(lines, 1):
        assert not raw_url.search(line), f"Raw URL at line {idx}"

def test_tier_a2_uniform_contract_symbols():
    assert orch.EXPECTED_ACCOUNT_ID == "123456789012"
    assert orch.LEAST_PRIVILEGE_POLICY["Version"] == "2012-10-17"
    assert callable(orch.verify_account_lock)
    assert callable(orch.cleanup_resources)
    all_pillars = {p for stage in orch.PILLAR_STAGE_MAP.values() for p in stage}
    assert len(all_pillars) == 23

def test_tier_a3_zero_trust_rogue_account_hijack_block():
    rogue_sts = boto3.client("sts", region_name="us-east-1")
    stub = Stubber(rogue_sts)
    stub.add_response("get_caller_identity", {"UserId": "ROGUE", "Account": "999999999999", "Arn": "arn:aws:iam::999999999999:root"})
    with stub:
        with pytest.raises(PermissionError, match="Rogue account blocked"):
            orch.verify_account_lock(rogue_sts)

def test_tier_a4_brutal_chaos_and_misconfiguration_injection():
    with pytest.raises(ValueError):
        orch.validate_orchestration_payload("invalid_mode", {})
    with pytest.raises(ValueError):
        orch.validate_orchestration_payload("enforce", {"cidr": "0.0.0.0/0"})
    with pytest.raises(ValueError):
        orch.validate_orchestration_payload("enforce", {"image_tag": "latest"})
    with pytest.raises(ValueError):
        orch.validate_orchestration_payload("enforce", {"privileged_container": True})
    with pytest.raises(ValueError):
        orch.validate_orchestration_payload("enforce", {"oidc_immutable_sub": False})
    with pytest.raises(ValueError):
        orch.validate_orchestration_payload("enforce", {"aml_risk_score": 92.5, "sar_triggered": False})

@mock_aws
def test_tier_b1_and_a5_live_stateful_cloud_and_cleanup():
    sts = boto3.client("sts", region_name="us-east-1")
    ssm = boto3.client("ssm", region_name="us-east-1")
    for mode in ("audit", "canary", "enforce"):
        res = orch.execute_23_pillar_pipeline(mode=mode, event={"cidr": "10.0.0.0/16", "image_tag": "sha256:abc", "oidc_immutable_sub": True, "aml_risk_score": 90.0, "sar_triggered": True}, ssm_client=ssm, sts_client=sts)
        assert res["status"] == "ORCHESTRATED_23_PILLARS"
    assert orch.cleanup_resources(ssm) is True
    assert len(orch.CREATED_RESOURCES) == 0

def test_tier_b2_botocore_official_schema_stubber_validation():
    ssm = boto3.client("ssm", region_name="us-east-1")
    stub = Stubber(ssm)
    stub.add_response("put_parameter", {"Version": 1, "Tier": "Standard"}, {"Name": "/secops/master-orchestrator/schema", "Value": "{}", "Type": "String", "Overwrite": True})
    stub.add_response("delete_parameter", {}, {"Name": "/secops/master-orchestrator/schema"})
    with stub:
        ssm.put_parameter(Name="/secops/master-orchestrator/schema", Value="{}", Type="String", Overwrite=True)
        ssm.delete_parameter(Name="/secops/master-orchestrator/schema")
