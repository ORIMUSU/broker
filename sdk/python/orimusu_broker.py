"""ORIMUSU Broker v0.5 Thin Python 3 SDK Client (Python stdlib only; zero external deps)."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional


class BrokerError(Exception):
    def __init__(
        self,
        message: str,
        *,
        status: int = 0,
        code: str = "BROKER_ERROR",
        body: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.body = body


class BrokerAuthError(BrokerError):
    def __init__(
        self,
        message: str = "Unauthorized",
        *,
        status: int = 401,
        code: str = "HTTP_UNAUTHORIZED",
        body: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(message, status=status, code=code, body=body)


class BrokerDeniedError(BrokerError):
    def __init__(
        self,
        message: str = "Action denied",
        *,
        status: int = 403,
        code: str = "OWNER_DENIED",
        reason_code: Optional[str] = None,
        do_not_retry: bool = True,
        body: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(message, status=status, code=code, body=body)
        self.reason_code = reason_code or (body.get("reason_code") if body else None) or code
        self.do_not_retry = bool(
            body.get("do_not_retry", do_not_retry) if isinstance(body, dict) else do_not_retry
        )


class BrokerApprovalPendingError(BrokerError):
    def __init__(
        self,
        message: str = "Action requires owner approval",
        *,
        status: int = 202,
        code: str = "APPROVAL_PENDING",
        card_id: Optional[str] = None,
        card_sha256: Optional[str] = None,
        expires_at: Optional[str] = None,
        policy: Optional[Dict[str, Any]] = None,
        body: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(message, status=status, code=code, body=body)
        self.card_id = card_id or (body.get("card_id") if isinstance(body, dict) else None)
        self.card_sha256 = card_sha256 or (body.get("card_sha256") if isinstance(body, dict) else None)
        self.expires_at = expires_at or (body.get("expires_at") if isinstance(body, dict) else None)
        self.policy = policy or (body.get("policy") if isinstance(body, dict) else None)


class BrokerConflictError(BrokerError):
    def __init__(
        self,
        message: str = "Conflict",
        *,
        status: int = 409,
        code: str = "BROKER_CONFLICT",
        body: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(message, status=status, code=code, body=body)


class OrimusuBrokerClient:
    """Thin loopback-only HTTP client for ORIMUSU Broker v0.5."""

    def __init__(self, base_url: str, token: str, *, timeout_s: float = 30.0) -> None:
        if not isinstance(base_url, str) or not base_url:
            raise ValueError("base_url is required")
        if not isinstance(token, str) or not token:
            raise ValueError("token is required")
        parsed = urllib.parse.urlparse(base_url)
        if parsed.scheme != "http" or parsed.hostname != "127.0.0.1":
            raise ValueError("ORIMUSU Broker HTTP SDK only connects to http://127.0.0.1:<port>")
        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            raise ValueError("ORIMUSU Broker HTTP SDK rejects URLs containing userinfo (username/password)")
        self._base_url = base_url.rstrip("/")
        self._token = token
        self._timeout_s = timeout_s

    def _request(
        self,
        method: str,
        path: str,
        payload: Optional[Dict[str, Any]] = None,
        *,
        timeout_s: Optional[float] = None,
    ) -> Dict[str, Any]:
        url = self._base_url + path
        data: Optional[bytes] = None
        headers = {
            "Authorization": f"Bearer {self._token}",
            "Accept": "application/json",
        }
        if payload is not None:
            data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            # Never route loopback requests (and the Bearer token) through environment proxies.
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open(req, timeout=timeout_s or self._timeout_s) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as err:
            raw = err.read().decode("utf-8", errors="replace")
            try:
                body = json.loads(raw) if raw.strip() else None
            except json.JSONDecodeError:
                body = None
            status = err.code
            code = body.get("code", f"HTTP_{status}") if isinstance(body, dict) else f"HTTP_{status}"
            msg = body.get("error", f"HTTP {status}") if isinstance(body, dict) else f"HTTP {status}"
            if status == 401:
                raise BrokerAuthError(msg, status=status, code=code, body=body) from None
            if status == 403:
                raise BrokerDeniedError(
                    msg,
                    status=status,
                    code=code,
                    reason_code=body.get("reason_code") if isinstance(body, dict) else code,
                    do_not_retry=body.get("do_not_retry", True) if isinstance(body, dict) else True,
                    body=body,
                ) from None
            if status == 409:
                raise BrokerConflictError(msg, status=status, code=code, body=body) from None
            raise BrokerError(msg, status=status, code=code, body=body) from None
        except urllib.error.URLError as err:
            raise BrokerError(f"Network error: {err.reason}", code="HTTP_NETWORK_ERROR") from None

    def health(self) -> Dict[str, Any]:
        return self._request("GET", "/v1/health")

    def list_grants(self) -> List[Dict[str, Any]]:
        data = self._request("GET", "/v1/grants")
        return list(data.get("grants", []))

    def list_denies(self) -> List[Dict[str, Any]]:
        data = self._request("GET", "/v1/denies")
        return list(data.get("denies", []))

    def propose_action(self, server: str, tool: str, args: Dict[str, Any], *, idempotency_key: Optional[str] = None) -> Dict[str, Any]:
        body: Dict[str, Any] = {"server": server, "tool": tool, "args": args}
        if idempotency_key is not None:
            body["idempotency_key"] = idempotency_key
        return self._request("POST", "/v1/actions/propose", body)

    def get_approval(self, card_id: str, *, wait_ms: int = 0) -> Dict[str, Any]:
        qs = f"?wait_ms={int(wait_ms)}" if wait_ms > 0 else ""
        t = max(self._timeout_s, (wait_ms / 1000.0) + 5.0)
        return self._request("GET", f"/v1/approvals/{urllib.parse.quote(card_id, safe='')}{qs}", timeout_s=t)

    def wait_for_approval(
        self,
        card_id: str,
        *,
        timeout_s: float = 30.0,
        poll_interval_s: float = 0.1,
    ) -> Dict[str, Any]:
        deadline = time.monotonic() + timeout_s
        while True:
            remaining_ms = max(0, int((deadline - time.monotonic()) * 1000))
            chunk_ms = min(remaining_ms, 2000)
            st = self.get_approval(card_id, wait_ms=chunk_ms)
            if st.get("state") != "pending":
                return st
            if time.monotonic() >= deadline:
                return st
            time.sleep(min(poll_interval_s, max(0.01, deadline - time.monotonic())))

    def execute_approved(
        self,
        card_id: str,
        *,
        expected_args_sha256: Optional[str] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {}
        if expected_args_sha256 is not None:
            payload["expected_args_sha256"] = expected_args_sha256
        return self._request(
            "POST",
            f"/v1/approvals/{urllib.parse.quote(card_id, safe='')}/execute",
            payload,
        )

    def run_guarded_action(
        self,
        server: str,
        tool: str,
        args: Dict[str, Any],
        *,
        wait_for_approval: bool = False,
        timeout_s: float = 30.0,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        proposal = self.propose_action(server, tool, args, idempotency_key=idempotency_key)
        if proposal.get("status") == "executed":
            return proposal
        if proposal.get("status") == "pending_approval":
            if not wait_for_approval:
                raise BrokerApprovalPendingError("Owner approval required", body=proposal)
            st = self.wait_for_approval(proposal["card_id"], timeout_s=timeout_s)
            if st.get("state") == "denied":
                raise BrokerDeniedError(
                    "Owner denied approval card",
                    status=403,
                    code="OWNER_DENIED",
                    reason_code="OWNER_DENIED",
                    do_not_retry=True,
                    body=st,
                )
            if st.get("state") != "approved":
                raise BrokerApprovalPendingError(
                    f"Approval card not approved: {st.get('state')}",
                    card_id=proposal.get("card_id"),
                    body=st,
                )
            return self.execute_approved(
                proposal["card_id"],
                expected_args_sha256=proposal.get("args_sha256"),
            )
        return proposal
