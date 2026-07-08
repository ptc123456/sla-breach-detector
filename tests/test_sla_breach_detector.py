import pytest
import json
from gltest import get_contract_factory
from gltest.assertions import tx_execution_succeeded, tx_execution_failed

@pytest.fixture
def contract(gl_client):
    factory = get_contract_factory(contract_file_path="SLABreachDetector.py")
    return factory.deploy()

def test_check_sla_compliant(contract, gl_client, accounts):
    gl_client.provider.make_request(method="sim_installMocks", params={
        "llm_mocks": {
            ".*": json.dumps({
                "compliance": "COMPLIANT",
                "impact_score": 5,
                "violated_terms": "None",
                "recommendation": "Service meets all SLA terms."
            })
        },
        "web_mocks": {
            ".*": {
                "status": 200,
                "body": "System uptime: 99.99%. Response time: 120ms. Incidents: 0."
            }
        }
    })

    acct = accounts[0]
    tx_receipt = contract.connect(acct).check_sla(args=[
        "https://status.example.com",
        "99.9% uptime, response time under 200ms"
    ]).transact()

    assert tx_execution_succeeded(tx_receipt), f"Transaction failed: {tx_receipt}"

    # Verify storage record
    record_json = contract.get_check(args=["0"]).call()
    record = json.loads(record_json)

    assert record["id"] == "0"
    assert record["service_url"] == "https://status.example.com"
    assert record["sla_terms"] == "99.9% uptime, response time under 200ms"
    assert record["compliance"] == "COMPLIANT"
    assert record["impact_score"] == 5
    assert record["violated_terms"] == "None"
    assert record["recommendation"] == "Service meets all SLA terms."
    assert len(record["checker"]) > 0

    # Verify stats
    stats_json = contract.get_stats().call()
    stats = json.loads(stats_json)
    assert stats["total_checks"] == 1
    assert stats["breach_count"] == 0
    assert stats["breach_rate_pct"] == 0

def test_check_sla_minor_breach(contract, gl_client, accounts):
    gl_client.provider.make_request(method="sim_installMocks", params={
        "llm_mocks": {
            ".*": json.dumps({
                "compliance": "MINOR_BREACH",
                "impact_score": 45,
                "violated_terms": "Uptime fell to 99.5%, below 99.9% requirement.",
                "recommendation": "Monitor response latency closely and request explanation."
            })
        },
        "web_mocks": {
            ".*": {
                "status": 200,
                "body": "System uptime: 99.50%. Response time: 180ms. Incidents: 1."
            }
        }
    })

    acct = accounts[0]
    tx_receipt = contract.connect(acct).check_sla(args=[
        "https://status.example.com",
        "99.9% uptime"
    ]).transact()

    assert tx_execution_succeeded(tx_receipt), f"Transaction failed: {tx_receipt}"

    # Verify storage record
    record_json = contract.get_check(args=["0"]).call()
    record = json.loads(record_json)

    assert record["compliance"] == "MINOR_BREACH"
    assert record["impact_score"] == 45
    assert record["violated_terms"] == "Uptime fell to 99.5%, below 99.9% requirement."

    # Verify stats
    stats_json = contract.get_stats().call()
    stats = json.loads(stats_json)
    assert stats["total_checks"] == 1
    assert stats["breach_count"] == 1
    assert stats["breach_rate_pct"] == 100

def test_check_sla_major_breach(contract, gl_client, accounts):
    gl_client.provider.make_request(method="sim_installMocks", params={
        "llm_mocks": {
            ".*": json.dumps({
                "compliance": "MAJOR_BREACH",
                "impact_score": 90,
                "violated_terms": "Uptime fell to 95.0% and response time was 800ms.",
                "recommendation": "Service is in major breach. Claim penalty refund."
            })
        },
        "web_mocks": {
            ".*": {
                "status": 200,
                "body": "System uptime: 95.00%. Response time: 800ms. Incidents: 5."
            }
        }
    })

    acct = accounts[0]
    tx_receipt = contract.connect(acct).check_sla(args=[
        "https://status.example.com",
        "99.9% uptime, response time under 200ms"
    ]).transact()

    assert tx_execution_succeeded(tx_receipt), f"Transaction failed: {tx_receipt}"

    # Verify storage record
    record_json = contract.get_check(args=["0"]).call()
    record = json.loads(record_json)

    assert record["compliance"] == "MAJOR_BREACH"
    assert record["impact_score"] == 90

    # Verify stats
    stats_json = contract.get_stats().call()
    stats = json.loads(stats_json)
    assert stats["total_checks"] == 1
    assert stats["breach_count"] == 1
    assert stats["breach_rate_pct"] == 100

def test_check_sla_unreachable_web(contract, gl_client, accounts):
    gl_client.provider.make_request(method="sim_installMocks", params={
        "llm_mocks": {
            ".*": json.dumps({
                "compliance": "COMPLIANT",
                "impact_score": 0,
                "violated_terms": "None",
                "recommendation": "None"
            })
        },
        "web_mocks": {
            ".*": {
                "status": 404,
                "body": ""
            }
        }
    })

    acct = accounts[0]
    tx_receipt = contract.connect(acct).check_sla(args=[
        "https://status.example.com",
        "99.9% uptime"
    ]).transact()

    assert tx_execution_succeeded(tx_receipt), f"Transaction failed: {tx_receipt}"

    # Verify storage record
    record_json = contract.get_check(args=["0"]).call()
    record = json.loads(record_json)

    assert record["compliance"] == "MINOR_BREACH"
    assert record["impact_score"] == 40
    assert "unreachable" in record["violated_terms"]

def test_invalid_url(contract, accounts):
    acct = accounts[0]
    tx_receipt = contract.connect(acct).check_sla(args=[
        "ftp://invalid-url.com",
        "99.9% uptime"
    ]).transact()
    assert tx_execution_failed(tx_receipt, match_std_err="service_url must start with http:// or https://")

def test_empty_sla_terms(contract, accounts):
    acct = accounts[0]
    tx_receipt = contract.connect(acct).check_sla(args=[
        "https://status.example.com",
        "   "
    ]).transact()
    assert tx_execution_failed(tx_receipt, match_std_err="sla_terms must not be empty")

def test_get_check_not_found(contract):
    with pytest.raises(Exception) as exc_info:
        contract.get_check(args=["999"]).call()
    assert "check record not found" in str(exc_info.value)

def test_get_checks_by_service(contract, gl_client, accounts):
    gl_client.provider.make_request(method="sim_installMocks", params={
        "llm_mocks": {
            ".*": json.dumps({
                "compliance": "COMPLIANT",
                "impact_score": 0,
                "violated_terms": "None",
                "recommendation": "None"
            })
        },
        "web_mocks": {
            ".*": {
                "status": 200,
                "body": "Uptime 100%"
            }
        }
    })

    acct = accounts[0]
    tx1 = contract.connect(acct).check_sla(args=["https://service-a.com/status", "uptime 99.9%"]).transact()
    assert tx_execution_succeeded(tx1)

    tx2 = contract.connect(acct).check_sla(args=["https://service-b.com/status", "uptime 99.9%"]).transact()
    assert tx_execution_succeeded(tx2)

    tx3 = contract.connect(acct).check_sla(args=["https://service-a.com/status", "uptime 99.9%"]).transact()
    assert tx_execution_succeeded(tx3)

    a_checks_json = contract.get_checks_by_service(args=["https://service-a.com/status"]).call()
    a_checks = json.loads(a_checks_json)
    assert len(a_checks) == 2
    assert a_checks[0]["service_url"] == "https://service-a.com/status"
    assert a_checks[1]["service_url"] == "https://service-a.com/status"

    b_checks_json = contract.get_checks_by_service(args=["https://service-b.com/status"]).call()
    b_checks = json.loads(b_checks_json)
    assert len(b_checks) == 1
    assert b_checks[0]["service_url"] == "https://service-b.com/status"

def test_get_all_checks(contract, gl_client, accounts):
    gl_client.provider.make_request(method="sim_installMocks", params={
        "llm_mocks": {
            ".*": json.dumps({
                "compliance": "COMPLIANT",
                "impact_score": 0,
                "violated_terms": "None",
                "recommendation": "None"
            })
        },
        "web_mocks": {
            ".*": {
                "status": 200,
                "body": "Uptime 100%"
            }
        }
    })

    acct = accounts[0]
    contract.connect(acct).check_sla(args=["https://service-a.com/status", "uptime 99.9%"]).transact()
    contract.connect(acct).check_sla(args=["https://service-b.com/status", "uptime 99.9%"]).transact()

    all_checks_json = contract.get_all_checks().call()
    all_checks = json.loads(all_checks_json)
    assert len(all_checks) == 2
    assert all_checks[0]["id"] == "0"
    assert all_checks[0]["service_url"] == "https://service-a.com/status"
    assert all_checks[1]["id"] == "1"
    assert all_checks[1]["service_url"] == "https://service-b.com/status"
