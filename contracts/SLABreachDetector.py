# v0.2.16
# { "Depends": "py-genlayer:1jb45aa8ynh2a9c9xn3b7qqh8sm5q93hwfp7jqmwsfhh8jpz09h6" }
from genlayer import *
import json
import typing
from dataclasses import dataclass

@allow_storage
@dataclass
class SLARecord:
    service_url: str
    sla_terms: str
    compliance: str
    impact_score: bigint
    violated_terms: str
    recommendation: str
    checker: str

def _norm_compliance(raw: str) -> str:
    v = str(raw or "").strip().upper().replace(" ", "_").replace("-", "_")
    if "MAJOR" in v or "SEVERE" in v or "CRITICAL" in v or "SERIOUS" in v:
        return "MAJOR_BREACH"
    if "MINOR" in v or "PARTIAL" in v or "WARN" in v or "SLIGHT" in v:
        return "MINOR_BREACH"
    if "COMPLIANT" in v or "PASS" in v or "OK" == v or "MET" in v or "GOOD" in v:
        return "COMPLIANT"
    if "BREACH" in v or "FAIL" in v or "VIOLAT" in v:
        return "MINOR_BREACH"
    return "MINOR_BREACH"

def _impact_band(s) -> int:
    try:
        s = int(s)
    except Exception:
        s = 0
    if s <= 35:
        return 0
    if s <= 70:
        return 1
    return 2

@allow_storage
class Contract(gl.Contract):
    checks: TreeMap[str, SLARecord]
    next_id: bigint
    total_checks: bigint
    breach_count: bigint

    def __init__(self):
        self.next_id = bigint(0)
        self.total_checks = bigint(0)
        self.breach_count = bigint(0)

    @gl.public.write
    def check_sla(self, service_url: str, sla_terms: str) -> None:
        if not service_url or not (service_url.startswith("http://") or service_url.startswith("https://")):
            raise gl.vm.UserError("service_url must start with http:// or https://")
        if not sla_terms or not sla_terms.strip():
            raise gl.vm.UserError("sla_terms must not be empty")

        service_url_clean = service_url.strip()
        sla_terms_clean = sla_terms.strip()

        def leader_fn() -> str:
            try:
                page = gl.nondet.web.render(service_url_clean, mode="text")
                status_content = (page or "")[:6000]
            except Exception:
                status_content = ""

            if not status_content.strip():
                return json.dumps({
                    "compliance": "MINOR_BREACH",
                    "impact_score": 40,
                    "violated_terms": "Service status page unreachable - service may be experiencing downtime",
                    "recommendation": "Check status page connection manually or contact service provider."
                }, sort_keys=True)

            prompt = (
                "You are an SLA compliance auditor on a decentralized monitoring panel.\n"
                "Evaluate whether the service at the given URL is complying with its SLA terms based on the status page information.\n\n"
                "SLA TERMS:\n" + sla_terms_clean + "\n\n"
                "SERVICE STATUS PAGE CONTENT:\n"
                "---\n" + status_content + "\n---\n\n"
                "Instructions:\n"
                "- Compare the actual service status against each SLA term.\n"
                "- Look for uptime percentages, incident counts, response times, and any reported outages.\n"
                "- Consider both current status and recent history shown on the page.\n\n"
                "Rules:\n"
                "- COMPLIANT: Service meets all SLA terms, no breaches detected.\n"
                "- MINOR_BREACH: Service has minor violations (e.g., slightly below uptime target, occasional slow response).\n"
                "- MAJOR_BREACH: Service has significant violations (e.g., extended outage, multiple SLA terms breached).\n"
                "- If status page is empty or unreachable, rate as MINOR_BREACH with impact_score 40 (service may be down).\n"
                "- impact_score: 0=no impact, 50=moderate business impact, 100=critical business impact.\n\n"
                "Respond ONLY as JSON (no markdown, no extra text):\n"
                '{"compliance":"COMPLIANT"|"MINOR_BREACH"|"MAJOR_BREACH","impact_score":<integer 0-100>,"violated_terms":"<list of violated terms or None>","recommendation":"<actionable recommendation>"}'
            )

            res = gl.nondet.exec_prompt(prompt, response_format="json")

            try:
                raw_compliance = str(res.get("compliance", "MINOR_BREACH"))
                raw_impact = res.get("impact_score", 0)
                raw_violated = str(res.get("violated_terms", "None"))
                raw_rec = str(res.get("recommendation", "None"))
            except Exception:
                raw_compliance = "MINOR_BREACH"
                raw_impact = 0
                raw_violated = "Error parsing LLM response"
                raw_rec = "Please retry request"

            compliance_norm = _norm_compliance(raw_compliance)
            try:
                impact_val = int(raw_impact)
            except Exception:
                impact_val = 0
            impact_clamped = max(0, min(100, impact_val))
            violated_truncated = raw_violated.strip()[:500]
            rec_truncated = raw_rec.strip()[:500]

            return json.dumps({
                "compliance": compliance_norm,
                "impact_score": impact_clamped,
                "violated_terms": violated_truncated,
                "recommendation": rec_truncated
            }, sort_keys=True)

        def validator_fn(leader_res: typing.Any) -> bool:
            if not isinstance(leader_res, gl.vm.Return):
                return False
            try:
                leader = json.loads(leader_res.calldata)
            except Exception:
                return False

            try:
                mine = json.loads(leader_fn())
            except Exception:
                return False

            if _norm_compliance(leader.get("compliance")) != _norm_compliance(mine.get("compliance")):
                return False

            if _impact_band(leader.get("impact_score")) != _impact_band(mine.get("impact_score")):
                return False

            return True

        raw = gl.vm.run_nondet_unsafe(leader_fn, validator_fn)
        p = json.loads(raw)

        sender_addr = gl.message.sender_address
        try:
            checker_str = sender_addr.as_hex
        except Exception:
            checker_str = str(sender_addr)

        res_compliance = _norm_compliance(p.get("compliance"))
        res_impact = bigint(max(0, min(100, int(p.get("impact_score", 0)))))
        res_violated = str(p.get("violated_terms", "")).strip()[:500] or "None"
        res_rec = str(p.get("recommendation", "")).strip()[:500] or "None"

        rid = str(self.next_id)
        self.checks[rid] = SLARecord(
            service_url=service_url_clean,
            sla_terms=sla_terms_clean,
            compliance=res_compliance,
            impact_score=res_impact,
            violated_terms=res_violated,
            recommendation=res_rec,
            checker=checker_str
        )

        self.next_id = self.next_id + bigint(1)
        self.total_checks = self.total_checks + bigint(1)
        if res_compliance in ["MINOR_BREACH", "MAJOR_BREACH"]:
            self.breach_count = self.breach_count + bigint(1)

    @gl.public.view
    def get_check(self, check_id: str) -> str:
        if check_id not in self.checks:
            raise gl.vm.UserError("check record not found")
        r = self.checks[check_id]
        return json.dumps({
            "id": check_id,
            "service_url": r.service_url,
            "sla_terms": r.sla_terms,
            "compliance": r.compliance,
            "impact_score": int(r.impact_score),
            "violated_terms": r.violated_terms,
            "recommendation": r.recommendation,
            "checker": r.checker
        })

    @gl.public.view
    def get_all_checks(self) -> str:
        records = []
        limit = int(self.next_id)
        for i in range(limit):
            key = str(i)
            if key in self.checks:
                r = self.checks[key]
                records.append({
                    "id": key,
                    "service_url": r.service_url,
                    "sla_terms": r.sla_terms,
                    "compliance": r.compliance,
                    "impact_score": int(r.impact_score),
                    "violated_terms": r.violated_terms,
                    "recommendation": r.recommendation,
                    "checker": r.checker
                })
        return json.dumps(records)

    @gl.public.view
    def get_checks_by_service(self, service_url: str) -> str:
        records = []
        search_url = service_url.strip().lower()
        limit = int(self.next_id)
        for i in range(limit):
            key = str(i)
            if key in self.checks:
                r = self.checks[key]
                if r.service_url.strip().lower() == search_url:
                    records.append({
                        "id": key,
                        "service_url": r.service_url,
                        "sla_terms": r.sla_terms,
                        "compliance": r.compliance,
                        "impact_score": int(r.impact_score),
                        "violated_terms": r.violated_terms,
                        "recommendation": r.recommendation,
                        "checker": r.checker
                    })
        return json.dumps(records)

    @gl.public.view
    def get_stats(self) -> str:
        total = int(self.total_checks)
        breaches = int(self.breach_count)
        breach_rate = 0
        if total > 0:
            breach_rate = int((breaches * 100) / total)
        return json.dumps({
            "total_checks": total,
            "breach_count": breaches,
            "breach_rate_pct": breach_rate
        })
