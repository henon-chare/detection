import asyncio
import os
import math
import re
import time
from dataclasses import dataclass
from typing import Dict, List, Optional
from urllib.parse import urljoin, urlparse

import requests


@dataclass(frozen=True)
class PayloadTemplate:
    owasp: str
    severity: str
    title: str
    path: str
    payload: str
    method: str = "GET"


class DetectionEngine:
    _shared_system = None
    _model_ready: Optional[bool] = None
    _model_error: Optional[str] = None

    def __init__(self):
        self.scanner = WebsiteScanner()
        self.payloads = [
            PayloadTemplate(
                owasp="A03-Injection",
                severity="critical",
                title="SQL Injection Probe",
                path="/search",
                payload="?q=' OR '1'='1",
            ),
            PayloadTemplate(
                owasp="A03-Injection",
                severity="high",
                title="Cross-Site Scripting Probe",
                path="/search",
                payload="?q=<script>alert(1)</script>",
            ),
            PayloadTemplate(
                owasp="A10-ServerSideRequestForgery",
                severity="high",
                title="SSRF Probe",
                path="/proxy",
                payload="?url=http://127.0.0.1:80",
            ),
            PayloadTemplate(
                owasp="A05-SecurityMisconfiguration",
                severity="warning",
                title="Sensitive File Probe",
                path="/.env",
                payload="",
            ),
            PayloadTemplate(
                owasp="A01-BrokenAccessControl",
                severity="warning",
                title="Admin Surface Probe",
                path="/admin",
                payload="",
            ),
            PayloadTemplate(
                owasp="A09-SecurityLoggingMonitoringFailures",
                severity="warning",
                title="Debug Endpoint Probe",
                path="/debug",
                payload="?trace=true",
            ),
        ]

    def _ensure_model_loaded(self) -> None:
        if DetectionEngine._model_ready is not None:
            return

        try:
            from model import OWASPSystem, Config

            config = Config(device="cpu")
            system = OWASPSystem(config)
            checkpoint_path = os.path.join(os.path.dirname(__file__), "owasp_trained_model.pth")
            DetectionEngine._model_ready = system.load_checkpoint(checkpoint_path)
            DetectionEngine._shared_system = system if DetectionEngine._model_ready else None
            DetectionEngine._model_error = None if DetectionEngine._model_ready else "Checkpoint unavailable or incompatible"
        except Exception as exc:
            DetectionEngine._shared_system = None
            DetectionEngine._model_ready = False
            DetectionEngine._model_error = str(exc)

    async def scan_target(self, target_url: str, progress_callback=None) -> Dict:
        return await asyncio.to_thread(self._scan_target_sync, target_url, progress_callback)

    def _scan_target_sync(self, target_url: str, progress_callback=None) -> Dict:
        started = time.time()
        normalized_target = self._normalize_target(target_url)
        self._progress(progress_callback, "initializing", "Initializing scan context")
        self._ensure_model_loaded()
        findings: List[Dict] = []
        metrics = {
            "duration_seconds": 0.0,
            "payloads_tested": 0,
            "model_enabled": bool(DetectionEngine._model_ready),
            "model_source": "model.py" if DetectionEngine._model_ready else "heuristic-fallback",
            "model_error": DetectionEngine._model_error,
            "target": normalized_target,
            "ml_predictions": [],
        }

        self._progress(progress_callback, "headers", "Checking HTTP headers and TLS posture")
        for finding in self._scan_headers(normalized_target):
            findings.append(finding)

        for payload in self.payloads:
            metrics["payloads_tested"] += 1
            self._progress(progress_callback, payload.title, f"Running {payload.title}")
            probe, prediction = self._probe_payload(normalized_target, payload)
            if prediction:
                metrics["ml_predictions"].append(prediction)
            if probe:
                findings.append(probe)

        self._progress(progress_callback, "finalizing", "Scoring findings and preparing the report")
        findings = self._deduplicate_findings(findings)
        risk_score = self._calculate_risk_score(findings)
        metrics["duration_seconds"] = round(time.time() - started, 2)
        metrics["findings_by_severity"] = self._findings_by_severity(findings)

        return {
            "status": "completed",
            "risk_score": risk_score,
            "metrics": metrics,
            "findings": findings,
        }

    def _progress(self, callback, step: str, message: str) -> None:
        if callback:
            callback(step, message)

    def _scan_headers(self, target_url: str) -> List[Dict]:
        findings = []
        for item in self.scanner.scan(target_url):
            owasp = "A05-SecurityMisconfiguration"
            severity = "warning"
            if item["cat"] == "A02":
                owasp = "A02-CryptographicFailures"
                severity = "high"
            elif item["cat"] == "A06":
                owasp = "A06-VulnerableOutdatedComponents"
                severity = "warning"
            elif item["cat"] == "A09":
                owasp = "A09-SecurityLoggingMonitoringFailures"
                severity = "warning"

            findings.append(
                {
                    "owasp": owasp,
                    "severity": severity,
                    "title": item["msg"],
                    "description": f"Passive security check flagged: {item['msg']}.",
                    "evidence": item["msg"],
                    "location": target_url,
                    "remediation": self._remediation_for_owasp(owasp),
                    "confidence": 65,
                }
            )
        return findings

    def _probe_payload(self, base_url: str, payload: PayloadTemplate):
        url = urljoin(base_url.rstrip("/") + "/", payload.path.lstrip("/")) + payload.payload
        parsed_url = urlparse(url)
        request_target = f"{parsed_url.path or '/'}{parsed_url.query and '?' + parsed_url.query or ''}"
        ml = self._predict_request(base_url, request_target)

        response = None
        response_error = None
        try:
            response = requests.get(url, timeout=2.5, verify=False, allow_redirects=True)
        except Exception as exc:
            response_error = str(exc)

        suspicious = self._is_suspicious_response(payload, ml, response, response_error)
        if not suspicious:
            return None, ml

        evidence_parts = []
        if ml:
            evidence_parts.append(f"ML={ml['label']} ({ml['confidence']}%)")
        if response is not None:
            evidence_parts.append(f"HTTP {response.status_code}")
            body_hint = (response.text or "")[:160].replace("\n", " ").strip()
            if body_hint:
                evidence_parts.append(body_hint)
        if response_error:
            evidence_parts.append(response_error)

        confidence = max(
            55,
            ml["confidence"] if ml else 55,
            88 if response is not None and response.status_code < 500 else 0,
        )

        derived_owasp = self._detected_owasp(payload, ml, request_target)
        derived_severity = self._detected_severity(payload, ml, response, response_error)
        derived_title = self._detected_title(payload, ml, request_target)

        return {
            "owasp": derived_owasp,
            "severity": derived_severity,
            "title": derived_title,
            "description": self._build_description(payload, ml, response, response_error, derived_owasp),
            "evidence": " | ".join(evidence_parts),
            "location": url,
            "remediation": self._remediation_for_owasp(derived_owasp),
            "confidence": min(int(confidence), 99),
        }, ml

    def _predict_request(self, base_url: str, request_target: str) -> Optional[Dict]:
        if DetectionEngine._model_ready is not True or not DetectionEngine._shared_system:
            return self._heuristic_prediction(request_target)
        prediction = DetectionEngine._shared_system.predict_request(base_url, request_target)
        return {
            "label_id": prediction["label_id"],
            "label": prediction["label"],
            "confidence": prediction["confidence"],
            "request_text": prediction["request_text"],
            "is_malicious": prediction["is_malicious"],
        }

    def _heuristic_prediction(self, request_target: str) -> Dict:
        text = (request_target or "").lower()
        if any(token in text for token in ["union select", "<script", "alert(", " onerror", "../", ".env"]):
            return {"label_id": 3, "label": "A03-Injection", "confidence": 78.0}
        if any(token in text for token in ["/admin", "/login", "role=admin"]):
            return {"label_id": 1, "label": "A01-BrokenAccessControl", "confidence": 62.0}
        if any(token in text for token in ["url=http://127.0.0.1", "url=http://localhost", "metadata"]):
            return {"label_id": 10, "label": "A10-ServerSideRequestForgery", "confidence": 81.0}
        if any(token in text for token in [".env", "debug", "config", "token"]):
            return {"label_id": 5, "label": "A05-SecurityMisconfiguration", "confidence": 58.0}
        return {"label_id": 0, "label": "Benign", "confidence": 70.0}

    def _is_suspicious_response(self, payload: PayloadTemplate, ml: Optional[Dict], response, response_error: Optional[str]) -> bool:
        request_target = f"{payload.path}{payload.payload}"
        if self._ml_supports_payload(payload, ml, request_target):
            return True

        if response_error:
            return payload.owasp == "A10-ServerSideRequestForgery"

        if response is None:
            return False

        body = (response.text or "").lower()
        query_payload = payload.payload.lower()
        payload_markers = [
            "sql",
            "syntax",
            "mysql",
            "postgres",
            "<script>alert(1)</script>",
            "root:x:0:0",
            "aws",
            "127.0.0.1",
            "localhost",
            "admin",
        ]

        reflected_payload = any(marker in body for marker in payload_markers if marker in query_payload or marker in body)
        suspicious_status = response.status_code in {200, 401, 403, 500}
        ml_match = bool(ml and ml["label"] != "Benign" and ml["confidence"] >= 45)

        if payload.path in {"/.env", "/admin"} and response.status_code < 500:
            return True

        return reflected_payload or (suspicious_status and ml_match)

    def _build_description(self, payload: PayloadTemplate, ml: Optional[Dict], response, response_error: Optional[str], detected_owasp: str) -> str:
        if response_error:
            return f"The probe hit a connection-level failure while testing {detected_owasp}. This may indicate filtering, egress restrictions, or an unstable surface."

        parts = [f"Probe sent for {detected_owasp} using path `{payload.path}`."]
        if response is not None:
            parts.append(f"Server responded with HTTP {response.status_code}.")
        if ml and ml["label"] != "Benign":
            parts.append(f"The local model classified the request as {ml['label']} with {ml['confidence']}% confidence.")
            parts.append("This is model-guided evidence from the trained payload classifier and should be reviewed alongside the HTTP behavior.")
        return " ".join(parts)

    def _detected_owasp(self, payload: PayloadTemplate, ml: Optional[Dict], request_target: str) -> str:
        if self._ml_supports_payload(payload, ml, request_target) and self._same_family(payload.owasp, ml.get("label")):
            return ml["label"]
        return payload.owasp

    def _detected_severity(self, payload: PayloadTemplate, ml: Optional[Dict], response, response_error: Optional[str]) -> str:
        if ml and ml.get("confidence", 0) >= 98:
            return "critical"
        if ml and ml.get("confidence", 0) >= 85:
            return "high"
        if response_error and payload.owasp == "A10-ServerSideRequestForgery":
            return "high"
        return payload.severity

    def _detected_title(self, payload: PayloadTemplate, ml: Optional[Dict], request_target: str) -> str:
        if self._ml_supports_payload(payload, ml, request_target):
            pretty = payload.owasp.split("-", 1)[-1] if "-" in payload.owasp else payload.owasp
            return f"ML-Flagged Potential {pretty}"
        return payload.title

    def _ml_supports_payload(self, payload: PayloadTemplate, ml: Optional[Dict], request_target: str) -> bool:
        if not ml or not ml.get("is_malicious") or ml.get("confidence", 0) < 70:
            return False

        if self._same_family(payload.owasp, ml.get("label")):
            return True

        text = (request_target or "").lower()
        signature_map = {
            "A03-Injection": ["union", "select", "<script", "alert(", "onerror", "' or '1'='1"],
            "A10-ServerSideRequestForgery": ["url=http://", "url=https://", "127.0.0.1", "localhost", "metadata"],
            "A05-SecurityMisconfiguration": [".env", "/admin", "/debug", "trace=true"],
            "A01-BrokenAccessControl": ["/admin", "/login", "role=admin"],
            "A09-SecurityLoggingMonitoringFailures": ["/debug", "trace=true", "verbose"],
        }
        return any(token in text for token in signature_map.get(payload.owasp, []))

    def _same_family(self, expected: str, predicted: Optional[str]) -> bool:
        if not predicted:
            return False
        if expected == predicted:
            return True
        family_aliases = {
            "A03-Injection": {"A03-Injection"},
            "A10-ServerSideRequestForgery": {"A10-ServerSideRequestForgery"},
            "A05-SecurityMisconfiguration": {"A05-SecurityMisconfiguration", "A09-SecurityLoggingMonitoringFailures"},
            "A01-BrokenAccessControl": {"A01-BrokenAccessControl"},
            "A09-SecurityLoggingMonitoringFailures": {"A09-SecurityLoggingMonitoringFailures", "A05-SecurityMisconfiguration"},
        }
        return predicted in family_aliases.get(expected, {expected})

    def _deduplicate_findings(self, findings: List[Dict]) -> List[Dict]:
        seen = set()
        unique = []
        for finding in findings:
            key = (finding["owasp"], finding["title"], finding.get("location"))
            if key in seen:
                continue
            seen.add(key)
            unique.append(finding)
        return unique

    def _calculate_risk_score(self, findings: List[Dict]) -> int:
        weights = {"critical": 30, "high": 20, "warning": 10, "info": 5}
        total = sum(weights.get(f["severity"].lower(), 5) for f in findings)
        return min(total, 100)

    def _findings_by_severity(self, findings: List[Dict]) -> Dict[str, int]:
        counts = {"critical": 0, "high": 0, "warning": 0, "info": 0}
        for finding in findings:
            severity = finding["severity"].lower()
            counts[severity] = counts.get(severity, 0) + 1
        return counts

    def _normalize_target(self, target_url: str) -> str:
        url = (target_url or "").strip()
        if not url:
            return url
        if not url.startswith(("http://", "https://")):
            url = f"http://{url}"
        parsed = urlparse(url)
        if not parsed.netloc:
            raise ValueError("Invalid target URL")
        return url

    def _remediation_for_owasp(self, owasp: str) -> str:
        mapping = {
            "A01-BrokenAccessControl": "Restrict privileged routes, require authentication, and validate authorization on every request.",
            "A02-CryptographicFailures": "Enforce HTTPS, HSTS, and modern TLS configuration across the target.",
            "A03-Injection": "Use parameterized queries, output encoding, and strict server-side validation for untrusted input.",
            "A05-SecurityMisconfiguration": "Harden the deployment, disable debug artifacts, and remove exposed internal files or endpoints.",
            "A06-VulnerableOutdatedComponents": "Patch or replace components that disclose versions or are past supported releases.",
            "A09-SecurityLoggingMonitoringFailures": "Improve monitoring, alerting, and failure visibility around rejected or malformed traffic.",
            "A10-ServerSideRequestForgery": "Block outbound requests to internal networks and validate destination allowlists on proxy-style features.",
        }
        return mapping.get(owasp, "Review the affected component and apply the relevant OWASP mitigation guidance.")


def calculate_entropy(value: str) -> float:
    if not value:
        return 0.0
    probabilities = [float(value.count(char)) / len(value) for char in dict.fromkeys(value)]
    return -sum(prob * math.log(prob) / math.log(2.0) for prob in probabilities)


class WebsiteScanner:
    def scan(self, domain: str) -> List[Dict]:
        findings = []
        url = domain if domain.startswith("http") else f"http://{domain}"
        try:
            response = requests.get(url, timeout=2.5, verify=False)
            headers = response.headers
            if not url.startswith("https"):
                findings.append({"cat": "A02", "msg": "No HTTPS"})
            if "Strict-Transport-Security" not in headers:
                findings.append({"cat": "A02", "msg": "Missing HSTS"})
            for header in ["X-Frame-Options", "Content-Security-Policy", "X-Content-Type-Options"]:
                if header not in headers:
                    findings.append({"cat": "A05", "msg": f"Missing {header}"})
            server = headers.get("Server", "")
            if re.search(r"\d", server):
                findings.append({"cat": "A06", "msg": f"Version Exposed: {server}"})
        except Exception as exc:
            findings.append({"cat": "A09", "msg": f"Connection Failed: {exc}"})
        return findings
