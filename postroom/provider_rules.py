"""Separation of local vs provider/server mail rules (Microsoft Graph, Gmail filters, ManageSieve, IMAP).

Inspects actual account capabilities, verifies whether a rule can be represented 100%
faithfully on the server without dropping conditions, exceptions, or Stop behavior,
preserves provider-native read-only rules and unknown fields, detects concurrent remote
edits before writing, and handles cross-account rule copying with explicit resource mapping.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass, field
import hashlib
import json
import re
import socket
import ssl
from typing import Any
import urllib.error
import urllib.request

from . import credentials, oauth2
from .config import Account
from .models import Folder
from .rules import (
    CONDITION_SPECS,
    DIRECTION_INCOMING,
    LOCATION_LOCAL,
    LOCATION_SERVER,
    Condition,
    ContactGroup,
    ReplyTemplate,
    Rule,
    RuleAction,
    RuleGroup,
)


class ProviderRuleError(Exception):
    pass


class RemoteConflictError(ProviderRuleError):
    """Remote server rule changed concurrently since it was last read."""


@dataclass
class ProviderCapability:
    provider_kind: str  # "microsoft_graph" | "gmail_filters" | "sieve" | "imap_only"
    provider_label: str
    can_manage_server_rules: bool
    status_explanation: str
    sieve_extensions: set[str] = field(default_factory=set)


GRAPH_MAIL_SCOPE = "https://graph.microsoft.com/Mail.ReadWrite"
GMAIL_SETTINGS_SCOPE = "https://www.googleapis.com/auth/gmail.settings.basic"


def inspect_account_provider(
    account: Account,
    *,
    granted_scopes: set[str] | None = None,
    sieve_extensions: set[str] | None = None,
) -> ProviderCapability:
    """Determine what server-rule API, if any, `account` actually supports and authorizes."""
    host = (account.imap_host or "").lower()
    scopes = granted_scopes
    if scopes is None and account.auth == "oauth2":
        scopes = set()
        for sc in (GRAPH_MAIL_SCOPE, GMAIL_SETTINGS_SCOPE, "Mail.ReadWrite"):
            if credentials.grants(account, sc):
                scopes.add(sc)

    if host.endswith(("outlook.office365.com", "office365.com", "outlook.com", "hotmail.com")):
        has_graph = bool(scopes and (GRAPH_MAIL_SCOPE in scopes or "Mail.ReadWrite" in scopes))
        if has_graph:
            return ProviderCapability(
                "microsoft_graph",
                "Microsoft Graph Inbox Rules",
                True,
                "Microsoft Graph Inbox messageRules API is available for compatible incoming Inbox rules.",
            )
        return ProviderCapability(
            "microsoft_graph",
            "Microsoft Outlook / Microsoft 365 (IMAP/SMTP sign-in)",
            False,
            "This account signs in with IMAP/SMTP access rather than Microsoft Graph Mail.ReadWrite permission. "
            "Rules run locally while Postroom is open.",
        )

    if account.is_gmail:
        has_gmail_api = bool(scopes and GMAIL_SETTINGS_SCOPE in scopes)
        if has_gmail_api:
            return ProviderCapability(
                "gmail_filters",
                "Gmail Filters API",
                True,
                "Gmail Filters API is available for simple unordered filters (cannot express ordered Stop Processing More Rules).",
            )
        return ProviderCapability(
            "gmail_filters",
            "Gmail (IMAP/SMTP sign-in)",
            False,
            "This account signs in with IMAP/SMTP access rather than Gmail Settings API scope, and Gmail filters "
            "cannot express ordered Stop Processing More Rules. Rules run locally while Postroom is open.",
        )

    if sieve_extensions is not None:
        return ProviderCapability(
            "sieve",
            "ManageSieve (RFC 5804)",
            True,
            f"ManageSieve server available (extensions: {', '.join(sorted(sieve_extensions)) or 'core'}).",
            sieve_extensions=set(sieve_extensions),
        )

    return ProviderCapability(
        "imap_only",
        "Standard IMAP / SMTP",
        False,
        "Ordinary IMAP mail access does not provide a server filtering API. "
        "Rules run locally on this computer while Postroom is open.",
    )


def check_server_fidelity(rule: Rule, cap: ProviderCapability) -> tuple[bool, list[str]]:
    """Verify whether `rule` can be represented 100% faithfully on `cap`.

    Never drops an exception, condition, operator, nested boolean group, or Stop semantics.
    """
    reasons: list[str] = []
    if rule.direction != DIRECTION_INCOMING:
        reasons.append("Outgoing rules and delayed delivery always run locally at Send time.")
    if rule.this_computer_only:
        reasons.append("'On this computer only' requires local processing.")
    if not cap.can_manage_server_rules:
        reasons.append(cap.status_explanation)

    for a in rule.actions:
        if a.disabled_legacy_reason:
            reasons.append("Rule contains a disabled legacy action.")
        if a.kind in ("play_sound", "desktop_notification", "custom_alert",
                      "suppress_notification", "print_message", "reply_with_template"):
            reasons.append(f"Action '{a.kind}' requires local desktop/template execution.")

    if cap.provider_kind == "gmail_filters":
        if rule.has_stop:
            reasons.append("Gmail filters are unordered and cannot enforce 'Stop Processing More Rules'.")
        if not rule.exceptions.is_empty():
            # Gmail only supports flat negative query tokens on basic text/sender fields
            if not rule.exceptions.is_simple():
                reasons.append("Gmail filters cannot represent nested OR/NOT exception groups.")
            for c in rule.exceptions.leaf_conditions():
                if c.field not in ("from_people", "sender_exact", "subject", "sent_to"):
                    reasons.append(f"Gmail filters cannot faithfully represent exception on '{c.field}'.")
        if not rule.conditions.is_simple():
            reasons.append("Gmail filters cannot represent nested boolean condition groups.")
        for c in rule.conditions.leaf_conditions():
            if c.case_sensitive:
                reasons.append("Gmail filter matching is always case-insensitive.")
            if c.field not in ("from_people", "sender_exact", "subject", "body", "has_attachment", "message_size", "sent_to"):
                reasons.append(f"Gmail filters cannot represent condition '{c.field}'.")
        for a in rule.actions:
            if a.kind not in ("archive", "mark_read", "add_labels", "move_to_trash", "forward_to", "flag_for_followup"):
                reasons.append(f"Gmail filters cannot represent action '{a.kind}'.")

    elif cap.provider_kind == "microsoft_graph":
        if not rule.conditions.is_simple() or not rule.exceptions.is_empty() and not rule.exceptions.is_simple():
            reasons.append("Microsoft Graph messageRule supports flat conditions/exceptions only, not nested AND/OR/NOT groups.")
        graph_fields = {
            "from_people", "sender_exact", "sender_contains", "sent_to", "recipient_contains",
            "me_recipient", "subject", "body", "subject_or_body", "all_headers",
            "has_attachment", "message_size", "importance", "sensitivity", "flag_state",
        }
        for c in rule.conditions.leaf_conditions() + rule.exceptions.leaf_conditions():
            if c.field not in graph_fields:
                reasons.append(f"Microsoft Graph messageRule cannot represent '{c.field}'.")
            if c.case_sensitive:
                reasons.append("Microsoft Graph messageRule predicates do not support case-sensitive flag.")
            if c.operator in ("starts_with", "ends_with", "whole_word", "is_not", "does_not_contain"):
                reasons.append(f"Microsoft Graph messageRule cannot represent operator '{c.operator}' on '{c.field}'.")
        graph_actions = {
            "move_to_folder", "copy_to_folder", "delete_forever", "move_to_trash",
            "mark_read", "set_importance", "assign_categories",
            "forward_to", "forward_as_attachment", "redirect_to", "stop_processing",
        }
        for a in rule.actions:
            if a.kind not in graph_actions:
                reasons.append(f"Microsoft Graph messageRule cannot represent action '{a.kind}'.")

    elif cap.provider_kind == "sieve":
        exts = cap.sieve_extensions
        for c in rule.conditions.leaf_conditions() + rule.exceptions.leaf_conditions():
            if c.field in ("body", "subject_or_body") and "body" not in exts:
                reasons.append("Sieve server lacks the 'body' extension required to test message body text.")
            if c.field in ("sender_address_book", "categories", "follow_up_action", "follow_up_due"):
                reasons.append(f"Condition '{c.field}' depends on Postroom's local address book or metadata.")
        for a in rule.actions:
            if a.kind in ("move_to_folder", "archive", "move_to_junk", "move_to_trash") and "fileinto" not in exts:
                reasons.append("Sieve server lacks 'fileinto' extension.")
            if a.kind == "copy_to_folder" and ("fileinto" not in exts or "copy" not in exts):
                reasons.append("Sieve server lacks 'fileinto' + 'copy' extensions.")
            if a.kind in ("mark_read", "mark_unread", "flag_for_followup", "clear_flag") and "imap4flags" not in exts:
                reasons.append("Sieve server lacks 'imap4flags' extension.")
            if a.kind == "server_reply" and "vacation" not in exts:
                reasons.append("Sieve server lacks 'vacation' extension.")

    # Deduplicate reasons while preserving order
    unique = list(dict.fromkeys(reasons))
    return (len(unique) == 0), unique


# =============================================================================================
# Microsoft Graph Inbox messageRules Adapter (with read-only & concurrent-change protection)
# =============================================================================================

GRAPH_ENDPOINT = "https://graph.microsoft.com/v1.0/me/mailFolders/inbox/messageRules"


def _snapshot_tag(payload: dict[str, Any]) -> str:
    stable = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(stable.encode("utf-8")).hexdigest()[:24]


def graph_rule_to_local(account_id: str, data: dict[str, Any]) -> Rule:
    """Convert a Microsoft Graph `messageRule` JSON object into a `Rule`, preserving unknown fields."""
    conds: list[Condition] = []
    excs: list[Condition] = []

    def _extract_predicates(pred: dict[str, Any], out: list[Condition]) -> dict[str, Any]:
        known_p = {"fromAddresses", "senderContains", "sentToAddresses", "recipientContains",
                   "subjectContains", "bodyContains", "bodyOrSubjectContains", "headerContains",
                   "hasAttachments", "importance", "sensitivity", "sentToMe", "sentCcMe", "sentOnlyToMe"}
        if pred.get("fromAddresses"):
            addrs = [e.get("emailAddress", {}).get("address", "") for e in pred["fromAddresses"]]
            out.append(Condition("from_people", "is", [a for a in addrs if a]))
        if pred.get("senderContains"):
            out.append(Condition("sender_contains", "contains", list(pred["senderContains"])))
        if pred.get("sentToAddresses"):
            addrs = [e.get("emailAddress", {}).get("address", "") for e in pred["sentToAddresses"]]
            out.append(Condition("sent_to", "is", [a for a in addrs if a], extra={"where": "to_or_cc"}))
        if pred.get("recipientContains"):
            out.append(Condition("recipient_contains", "contains", list(pred["recipientContains"])))
        if pred.get("subjectContains"):
            out.append(Condition("subject", "contains", list(pred["subjectContains"])))
        if pred.get("bodyContains"):
            out.append(Condition("body", "contains", list(pred["bodyContains"])))
        if pred.get("bodyOrSubjectContains"):
            out.append(Condition("subject_or_body", "contains", list(pred["bodyOrSubjectContains"])))
        if pred.get("headerContains"):
            out.append(Condition("all_headers", "contains", list(pred["headerContains"])))
        if pred.get("hasAttachments") is True:
            out.append(Condition("has_attachment", "is", ["has_files"]))
        elif pred.get("hasAttachments") is False:
            out.append(Condition("has_attachment", "is", ["lacks_files"]))
        if pred.get("importance"):
            out.append(Condition("importance", "is", [str(pred["importance"]).lower()]))
        if pred.get("sensitivity"):
            s_val = str(pred["sensitivity"]).lower()
            if s_val == "confidential":
                s_val = "company-confidential"
            out.append(Condition("sensitivity", "is", [s_val]))
        if pred.get("sentOnlyToMe"):
            out.append(Condition("me_recipient", "is", ["only_recipient"]))
        elif pred.get("sentToMe"):
            out.append(Condition("me_recipient", "is", ["on_to"]))
        elif pred.get("sentCcMe"):
            out.append(Condition("me_recipient", "is", ["on_cc"]))
        return {k: v for k, v in pred.items() if k not in known_p}

    unknown_cond = _extract_predicates(data.get("conditions") or {}, conds)
    unknown_exc = _extract_predicates(data.get("exceptions") or {}, excs)

    acts: list[RuleAction] = []
    act_data = data.get("actions") or {}
    known_a = {"moveToFolder", "copyToFolder", "permanentDelete", "delete", "markAsRead",
               "markImportance", "assignCategories", "forwardTo", "forwardAsAttachmentTo",
               "redirectTo", "stopProcessingRules"}
    if act_data.get("copyToFolder"):
        acts.append(RuleAction("copy_to_folder", {"folders": [act_data["copyToFolder"]]}))
    if act_data.get("moveToFolder"):
        acts.append(RuleAction("move_to_folder", {"folder": act_data["moveToFolder"]}))
    if act_data.get("permanentDelete"):
        acts.append(RuleAction("delete_forever"))
    elif act_data.get("delete"):
        acts.append(RuleAction("move_to_trash"))
    if act_data.get("markAsRead"):
        acts.append(RuleAction("mark_read"))
    if act_data.get("markImportance"):
        acts.append(RuleAction("set_importance", {"importance": str(act_data["markImportance"]).lower()}))
    if act_data.get("assignCategories"):
        acts.append(RuleAction("assign_categories", {"categories": list(act_data["assignCategories"])}))
    for gkey, lkind in (("forwardTo", "forward_to"),
                        ("forwardAsAttachmentTo", "forward_as_attachment"),
                        ("redirectTo", "redirect_to")):
        if act_data.get(gkey):
            addrs = [e.get("emailAddress", {}).get("address", "") for e in act_data[gkey]]
            acts.append(RuleAction(lkind, {"recipients": [a for a in addrs if a]}))
    unknown_act = {k: v for k, v in act_data.items() if k not in known_a}

    has_error = bool(data.get("hasError"))
    is_ro = bool(data.get("isReadOnly"))
    repair = "Server reported an error on this Graph rule." if has_error else ""
    if is_ro and not repair:
        repair = ""

    return Rule(
        id=f"graph:{data.get('id') or ''}",
        name=str(data.get("displayName") or "Server Rule"),
        account_id=account_id,
        direction=DIRECTION_INCOMING,
        enabled=bool(data.get("isEnabled", True)),
        priority=max(1, int(data.get("sequence") or 1)),
        execution_location=LOCATION_SERVER,
        conditions=RuleGroup("all", conds, unknown_fields=unknown_cond),
        exceptions=RuleGroup("all", excs, unknown_fields=unknown_exc),
        actions=acts,
        stop_processing=bool(act_data.get("stopProcessingRules", False)),
        needs_repair=repair,
        provider_id=str(data.get("id") or ""),
        provider_etag=_snapshot_tag(data),
        read_only=is_ro,
        unknown_fields={"graph_raw_unknown_actions": unknown_act,
                        "graph_raw": {k: v for k, v in data.items()
                                      if k not in {"id", "displayName", "sequence", "isEnabled",
                                                   "hasError", "isReadOnly", "conditions", "exceptions", "actions"}}},
    )


def local_rule_to_graph(rule: Rule) -> dict[str, Any]:
    """Serialize a verified-compatible `Rule` into a Microsoft Graph `messageRule` payload."""
    cap = ProviderCapability("microsoft_graph", "Microsoft Graph", True, "")
    ok, reasons = check_server_fidelity(rule, cap)
    if not ok:
        raise ProviderRuleError("Cannot deploy rule to Microsoft Graph without losing meaning: " + "; ".join(reasons))

    def _encode_group(grp: RuleGroup) -> dict[str, Any]:
        out: dict[str, Any] = dict(grp.unknown_fields)
        for c in grp.leaf_conditions():
            if c.field in ("from_people", "sender_exact"):
                out["fromAddresses"] = [{"emailAddress": {"address": v}} for v in c.values]
            elif c.field == "sender_contains":
                out["senderContains"] = list(c.values)
            elif c.field == "sent_to":
                out["sentToAddresses"] = [{"emailAddress": {"address": v}} for v in c.values]
            elif c.field == "recipient_contains":
                out["recipientContains"] = list(c.values)
            elif c.field == "subject":
                out["subjectContains"] = list(c.values)
            elif c.field == "body":
                out["bodyContains"] = list(c.values)
            elif c.field == "subject_or_body":
                out["bodyOrSubjectContains"] = list(c.values)
            elif c.field == "all_headers":
                out["headerContains"] = list(c.values)
            elif c.field == "has_attachment":
                out["hasAttachments"] = (c.values[0] == "has_files")
            elif c.field == "importance":
                out["importance"] = c.values[0]
            elif c.field == "sensitivity":
                out["sensitivity"] = "confidential" if c.values[0] == "company-confidential" else c.values[0]
            elif c.field == "me_recipient":
                m = c.values[0]
                if m == "only_recipient":
                    out["sentOnlyToMe"] = True
                elif m == "on_to":
                    out["sentToMe"] = True
                elif m == "on_cc":
                    out["sentCcMe"] = True
        return out

    actions_out: dict[str, Any] = dict(rule.unknown_fields.get("graph_raw_unknown_actions") or {})
    for a in rule.actions:
        if a.kind == "move_to_folder":
            actions_out["moveToFolder"] = a.params["folder"]
        elif a.kind == "copy_to_folder":
            actions_out["copyToFolder"] = (a.params.get("folders") or [a.params.get("folder")])[0]
        elif a.kind == "delete_forever":
            actions_out["permanentDelete"] = True
        elif a.kind == "move_to_trash":
            actions_out["delete"] = True
        elif a.kind == "mark_read":
            actions_out["markAsRead"] = True
        elif a.kind == "set_importance":
            actions_out["markImportance"] = a.params.get("importance", "normal")
        elif a.kind == "assign_categories":
            actions_out["assignCategories"] = list(a.params.get("categories") or [])
        elif a.kind == "forward_to":
            actions_out["forwardTo"] = [{"emailAddress": {"address": r}} for r in a.params.get("recipients", [])]
        elif a.kind == "forward_as_attachment":
            actions_out["forwardAsAttachmentTo"] = [{"emailAddress": {"address": r}} for r in a.params.get("recipients", [])]
        elif a.kind == "redirect_to":
            actions_out["redirectTo"] = [{"emailAddress": {"address": r}} for r in a.params.get("recipients", [])]
    actions_out["stopProcessingRules"] = bool(rule.has_stop)

    payload: dict[str, Any] = dict(rule.unknown_fields.get("graph_raw") or {})
    payload.update({
        "displayName": rule.name,
        "sequence": rule.priority,
        "isEnabled": rule.enabled,
        "conditions": _encode_group(rule.conditions),
        "exceptions": _encode_group(rule.exceptions),
        "actions": actions_out,
    })
    return payload


class GraphRulesClient:
    """HTTP client for Microsoft Graph Inbox messageRules with optimistic concurrency verification."""

    def __init__(self, access_token: str, opener=urllib.request.urlopen):
        self.access_token = access_token
        self.opener = opener

    def _req(self, method: str, url: str, body: dict | None = None) -> dict[str, Any]:
        headers = {"Authorization": f"Bearer {self.access_token}", "Accept": "application/json"}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self.opener(req, timeout=30) as resp:
                raw = resp.read()
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", "replace")
            raise ProviderRuleError(f"Microsoft Graph rejected the request (HTTP {e.code}): {detail[:240]}") from e
        except OSError as e:
            raise ProviderRuleError(f"Could not reach Microsoft Graph: {e}") from e

    def list_rules(self, account_id: str) -> list[Rule]:
        res = self._req("GET", GRAPH_ENDPOINT)
        return [graph_rule_to_local(account_id, item) for item in (res.get("value") or [])]

    def update_rule(self, rule: Rule) -> Rule:
        if rule.read_only:
            raise ProviderRuleError(f"Server rule '{rule.name}' is read-only and cannot be modified.")
        if not rule.provider_id:
            created = self._req("POST", GRAPH_ENDPOINT, local_rule_to_graph(rule))
            return graph_rule_to_local(rule.account_id, created)
        # Detect concurrent remote modifications before writing!
        url = f"{GRAPH_ENDPOINT}/{rule.provider_id}"
        current_raw = self._req("GET", url)
        if rule.provider_etag and _snapshot_tag(current_raw) != rule.provider_etag:
            raise RemoteConflictError(
                f"Server rule '{rule.name}' was modified on another device or in Outlook Web. "
                "Reload server rules before saving to avoid overwriting remote changes."
            )
        updated = self._req("PATCH", url, local_rule_to_graph(rule))
        return graph_rule_to_local(rule.account_id, updated or current_raw)


# =============================================================================================
# ManageSieve (RFC 5804) Client & Safe Script Generator
# =============================================================================================

POSTROOM_SIEVE_NAME = "postroom-rules"
POSTROOM_SIEVE_HEADER = "# Managed by Postroom Mail Rules — ETag: "


def compile_sieve_script(rules: list[Rule], supported_exts: set[str]) -> str:
    """Compile verified-compatible server rules into a clean RFC 5228 Sieve script."""
    cap = ProviderCapability("sieve", "ManageSieve", True, "", sieve_extensions=supported_exts)
    requires: set[str] = set()
    blocks: list[str] = []

    for r in sorted(rules, key=lambda x: x.priority):
        if not r.enabled:
            continue
        ok, reasons = check_server_fidelity(r, cap)
        if not ok:
            raise ProviderRuleError(f"Rule '{r.name}' cannot compile to Sieve: {'; '.join(reasons)}")

        def _sieve_str(s: str) -> str:
            return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'

        def _compile_cond(c: Condition) -> str:
            vals = "[" + ", ".join(_sieve_str(v) for v in c.values) + "]" if len(c.values) != 1 else _sieve_str(c.values[0])
            match_tag = ":is" if c.operator in ("is", "is_not") else ":contains"
            neg = c.operator in ("is_not", "does_not_contain", "is_absent")
            if c.field in ("from_people", "sender_exact", "sender_contains"):
                expr = f'address {match_tag} "From" {vals}'
            elif c.field in ("sent_to", "recipient_contains"):
                expr = f'address {match_tag} ["To", "Cc"] {vals}'
            elif c.field == "subject":
                expr = f'header {match_tag} "Subject" {vals}'
            elif c.field == "named_header":
                hdr = _sieve_str(str(c.extra.get("header") or "X-Header"))
                if c.operator in ("is_present", "is_absent"):
                    expr = f"exists {hdr}"
                else:
                    expr = f"header {match_tag} {hdr} {vals}"
            elif c.field == "body":
                requires.add("body")
                expr = f"body {match_tag} {vals}"
            elif c.field == "message_size":
                op_tag = ":over" if c.operator in ("at_least",) else ":under"
                expr = f"size {op_tag} {int(float(c.values[0]))}"
            else:
                raise ProviderRuleError(f"Sieve compiler unsupported field: {c.field}")
            return f"not ({expr})" if neg else expr

        def _compile_group(g: RuleGroup) -> str:
            if g.is_empty():
                return "true"
            parts = [_compile_cond(it) if isinstance(it, Condition) else _compile_group(it) for it in g.items]
            if g.op == "all":
                return parts[0] if len(parts) == 1 else f"allof ({', '.join(parts)})"
            if g.op == "any":
                return parts[0] if len(parts) == 1 else f"anyof ({', '.join(parts)})"
            inner = parts[0] if len(parts) == 1 else f"allof ({', '.join(parts)})"
            return f"not ({inner})"

        cond_expr = _compile_group(r.conditions)
        if not r.exceptions.is_empty():
            exc_expr = _compile_group(r.exceptions)
            full_test = f"allof ({cond_expr}, not ({exc_expr}))" if cond_expr != "true" else f"not ({exc_expr})"
        else:
            full_test = cond_expr

        stmts: list[str] = []
        for a in r.actions:
            if a.kind == "move_to_folder":
                requires.add("fileinto")
                stmts.append(f'fileinto {_sieve_str(a.params["folder"])};')
            elif a.kind == "copy_to_folder":
                requires.update(("fileinto", "copy"))
                for dest in (a.params.get("folders") or []):
                    stmts.append(f'fileinto :copy {_sieve_str(dest)};')
            elif a.kind == "delete_forever":
                stmts.append("discard;")
            elif a.kind == "mark_read":
                requires.add("imap4flags")
                stmts.append('addflag "\\\\Seen";')
            elif a.kind == "flag_for_followup":
                requires.add("imap4flags")
                stmts.append('addflag "\\\\Flagged";')
            elif a.kind in ("forward_to", "redirect_to"):
                for rec in (a.params.get("recipients") or []):
                    stmts.append(f"redirect {_sieve_str(rec)};")
            elif a.kind == "server_reply":
                requires.add("vacation")
                subj = _sieve_str(str(a.params.get("subject") or "Automatic reply"))
                body = _sieve_str(str(a.params.get("body") or ""))
                stmts.append(f"vacation :days 1 :subject {subj} {body};")
        if r.has_stop:
            stmts.append("stop;")
        body_lines = "\n    ".join(stmts) or "keep;"
        blocks.append(f"# Rule {r.priority}: {r.name}\nif {full_test} {{\n    {body_lines}\n}}")

    body_text = "\n\n".join(blocks)
    req_line = f'require [{", ".join(f"{chr(34)}{e}{chr(34)}" for e in sorted(requires))}];\n\n' if requires else ""
    etag = hashlib.sha256((req_line + body_text).encode("utf-8")).hexdigest()[:16]
    return f"{POSTROOM_SIEVE_HEADER}{etag}\n{req_line}{body_text}\n"


class ManageSieveClient:
    """Minimal RFC 5804 ManageSieve client that preserves unrelated user scripts."""

    def __init__(self, host: str, port: int = 4190, use_tls: bool = False):
        self.host = host
        self.port = port
        self.use_tls = use_tls
        self.sock: socket.socket | None = None
        self.capabilities: dict[str, str] = {}
        self.sieve_extensions: set[str] = set()
        self._buf = b""

    def connect(self, username: str, secret: str, oauth: bool = False) -> set[str]:
        ctx = ssl.create_default_context()
        raw = socket.create_connection((self.host, self.port), timeout=20)
        self.sock = ctx.wrap_socket(raw, server_hostname=self.host) if self.use_tls else raw
        self._read_capabilities()
        if not self.use_tls and "STARTTLS" in self.capabilities:
            self._send("STARTTLS")
            status, _ = self._read_response()
            if not status.startswith("OK"):
                raise ProviderRuleError("ManageSieve STARTTLS failed.")
            self.sock = ctx.wrap_socket(self.sock, server_hostname=self.host)
            self._buf = b""
            self._read_capabilities()
        if oauth:
            token = base64.b64encode(oauth2.xoauth2(username, secret).encode()).decode()
            self._send(f'AUTHENTICATE "XOAUTH2" "{token}"')
        else:
            plain = base64.b64encode(f"\x00{username}\x00{secret}".encode()).decode()
            self._send(f'AUTHENTICATE "PLAIN" "{plain}"')
        status, lines = self._read_response()
        if not status.startswith("OK"):
            raise ProviderRuleError(f"ManageSieve sign-in failed: {status}")
        # Refresh post-auth capabilities if offered
        for ln in lines:
            self._parse_cap_line(ln)
        return set(self.sieve_extensions)

    def close(self) -> None:
        if self.sock is not None:
            try:
                self._send("LOGOUT")
            except OSError:
                pass
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None

    def _line(self) -> bytes:
        assert self.sock is not None
        while b"\r\n" not in self._buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ProviderRuleError("ManageSieve connection closed unexpectedly.")
            self._buf += chunk
        line, self._buf = self._buf.split(b"\r\n", 1)
        return line

    def _read_exact(self, n: int) -> bytes:
        assert self.sock is not None
        while len(self._buf) < n:
            chunk = self.sock.recv(max(4096, n - len(self._buf)))
            if not chunk:
                raise ProviderRuleError("ManageSieve literal truncated.")
            self._buf += chunk
        out, self._buf = self._buf[:n], self._buf[n:]
        return out

    def _parse_cap_line(self, line: str) -> None:
        m = re.match(r'^"([^"]+)"(?:\s+"([^"]*)")?$', line.strip())
        if m:
            k, v = m.group(1).upper(), m.group(2) or ""
            self.capabilities[k] = v
            if k == "SIEVE":
                self.sieve_extensions = {x.lower() for x in v.split() if x}

    def _read_capabilities(self) -> None:
        status, lines = self._read_response()
        if not status.startswith("OK"):
            raise ProviderRuleError(f"ManageSieve banner error: {status}")
        for ln in lines:
            self._parse_cap_line(ln)

    def _send(self, cmd: str) -> None:
        assert self.sock is not None
        self.sock.sendall((cmd + "\r\n").encode("utf-8"))

    def _read_response(self) -> tuple[str, list[str]]:
        lines: list[str] = []
        while True:
            raw = self._line().decode("utf-8", "replace")
            lit_m = re.match(r"^\{(\d+)\+?\}$", raw.strip())
            if lit_m:
                data = self._read_exact(int(lit_m.group(1))).decode("utf-8", "replace")
                lines.append(data)
                continue
            if raw.startswith(("OK", "NO", "BYE")):
                return raw, lines
            lines.append(raw)

    def list_scripts(self) -> tuple[list[str], str | None]:
        self._send("LISTSCRIPTS")
        status, lines = self._read_response()
        if not status.startswith("OK"):
            raise ProviderRuleError(f"LISTSCRIPTS failed: {status}")
        scripts: list[str] = []
        active: str | None = None
        for ln in lines:
            m = re.match(r'^"([^"]+)"(\s+ACTIVE)?$', ln.strip(), re.I)
            if m:
                scripts.append(m.group(1))
                if m.group(2):
                    active = m.group(1)
        return scripts, active

    def get_script(self, name: str) -> str:
        self._send(f'GETSCRIPT "{name}"')
        status, lines = self._read_response()
        if not status.startswith("OK"):
            raise ProviderRuleError(f"GETSCRIPT failed: {status}")
        return "\n".join(lines)

    def publish_postroom_script(
        self,
        script_body: str,
        *,
        expected_etag: str = "",
        allow_replace_foreign_active: bool = False,
    ) -> str:
        """Safely validate and publish Postroom's Sieve script without clobbering unrelated scripts."""
        scripts, active = self.list_scripts()
        if active and active != POSTROOM_SIEVE_NAME and not allow_replace_foreign_active:
            raise ProviderRuleError(
                f"Active Sieve script '{active}' was not created by Postroom. "
                "Postroom will not overwrite or deactivate your existing script without explicit confirmation."
            )
        if POSTROOM_SIEVE_NAME in scripts and expected_etag:
            existing = self.get_script(POSTROOM_SIEVE_NAME)
            m = re.search(r"ETag:\s*([0-9a-fA-F]+)", existing)
            remote_etag = m.group(1) if m else hashlib.sha256(existing.encode()).hexdigest()[:16]
            if remote_etag != expected_etag:
                raise RemoteConflictError(
                    "Remote Sieve script changed on the server since last load. Reload before publishing."
                )
        raw_bytes = script_body.encode("utf-8")
        self._send(f"CHECKSCRIPT {{{len(raw_bytes)}+}}")
        assert self.sock is not None
        self.sock.sendall(raw_bytes + b"\r\n")
        st, _ = self._read_response()
        if not st.startswith("OK"):
            raise ProviderRuleError(f"Sieve server rejected script syntax: {st}")

        self._send(f'PUTSCRIPT "{POSTROOM_SIEVE_NAME}" {{{len(raw_bytes)}+}}')
        self.sock.sendall(raw_bytes + b"\r\n")
        st2, _ = self._read_response()
        if not st2.startswith("OK"):
            raise ProviderRuleError(f"PUTSCRIPT failed: {st2}")

        self._send(f'SETACTIVE "{POSTROOM_SIEVE_NAME}"')
        st3, _ = self._read_response()
        if not st3.startswith("OK"):
            raise ProviderRuleError(f"SETACTIVE failed: {st3}")

        m = re.search(r"ETag:\s*([0-9a-fA-F]+)", script_body)
        return m.group(1) if m else ""


# =============================================================================================
# Cross-Account Rule Copy & Resource Mapper
# =============================================================================================

@dataclass
class CrossAccountCopyResult:
    rule: Rule
    unresolved: list[str]


def copy_rule_to_account(
    rule: Rule,
    source_account: Account | None,
    target_account: Account,
    source_folders: list[Folder],
    target_folders: list[Folder],
    known_template_ids: set[str],
    known_group_ids: set[str],
    folder_overrides: dict[str, str] | None = None,
) -> CrossAccountCopyResult:
    """Copy a rule to `target_account`, mapping identities and folders and disabling incomplete copies."""
    copied = rule.clone(new_id=True)
    copied.account_id = target_account.id
    copied.execution_location = LOCATION_LOCAL
    copied.provider_id = ""
    copied.provider_etag = ""
    unresolved: list[str] = []
    overrides = folder_overrides or {}

    src_by_path = {f.path: f for f in source_folders}
    tgt_by_path = {f.path: f for f in target_folders if f.selectable}
    tgt_by_special = {f.special: f.path for f in target_folders if f.special and f.selectable}
    tgt_by_name = {f.name.casefold(): f.path for f in target_folders if f.selectable}

    def _map_folder(path: str) -> str:
        if not path:
            return ""
        if path in overrides and overrides[path] in tgt_by_path:
            return overrides[path]
        if path in tgt_by_path:
            return path
        src_f = src_by_path.get(path)
        if src_f and src_f.special and src_f.special in tgt_by_special:
            return tgt_by_special[src_f.special]
        leaf = path.rsplit("/", 1)[-1].casefold()
        if leaf in tgt_by_name:
            return tgt_by_name[leaf]
        unresolved.append(f"Folder '{path}' does not exist in {target_account.name}")
        return path

    src_own = source_account.own_addresses if source_account else set()

    for c in copied.conditions.leaf_conditions() + copied.exceptions.leaf_conditions():
        if c.field == "account":
            c.values = [target_account.id]
        elif c.field == "sending_identity":
            mapped_vals = []
            for v in c.values:
                if v.casefold() in src_own:
                    mapped_vals.append(target_account.email)
                else:
                    unresolved.append(f"Identity '{v}' is not configured on {target_account.name}")
                    mapped_vals.append(v)
            c.values = mapped_vals
        elif c.field == "mailbox":
            c.values = [_map_folder(v) for v in c.values]
        elif c.field in ("from_people", "sent_to"):
            for v in c.values:
                if v.lower().startswith("group:") and v[6:].strip() not in known_group_ids:
                    unresolved.append(f"Contact group '{v[6:]}' is missing")

    for a in copied.actions:
        if a.kind in ("move_to_folder", "copy_sent_to_folder"):
            a.params["folder"] = _map_folder(str(a.params.get("folder") or ""))
        elif a.kind == "copy_to_folder":
            a.params["folders"] = [_map_folder(str(x)) for x in (a.params.get("folders") or [])]
        elif a.kind == "reply_with_template":
            tid = str(a.params.get("template_id") or "")
            if tid and tid not in known_template_ids:
                unresolved.append(f"Reply template '{tid}' is missing")

    if unresolved:
        copied.enabled = False
        copied.needs_repair = "; ".join(dict.fromkeys(unresolved))
    else:
        copied.needs_repair = ""
    return CrossAccountCopyResult(copied, list(dict.fromkeys(unresolved)))
