"""P5-compatible, bounded feedback for an actionable validation retry."""
import json


_STEPS = {"git_apply", "functional", "scanner", "attack", "p2_response_to_candidate"}
_BEGIN = "<P5-RETRY-DATA-BEGIN>"
_END = "<P5-RETRY-DATA-END>"
_TRUNCATED = "...[truncated]"


def _safe(value):
    text = str(value)
    text = text.replace(_BEGIN, "<P5-RETRY-DATA- BEGIN>")
    text = text.replace(_END, "<P5-RETRY-DATA- END>")
    text = text.replace("```", r"\u0060\u0060\u0060")
    return "".join(char if char in "\n\t" or ord(char) >= 32 else " " for char in text)


def _tail(value, limit=240):
    if not isinstance(value, str) or not value:
        return ""
    lines = _safe(value).splitlines()[-4:]
    text = "\n".join(lines)
    if len(text) > limit:
        text = _TRUNCATED + text[-(limit - len(_TRUNCATED)):]
    return text


def _json_line(name, value, limit=260):
    encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    line = f"{name}: {encoded}"
    if len(line) <= limit:
        return line
    # The JSON value remains valid when shortened by serializing a truncated string.
    available = max(16, limit - len(name) - 4)
    if isinstance(value, str):
        value = _TRUNCATED + value[-max(1, available - len(_TRUNCATED) - 2):]
    else:
        value = _TRUNCATED
    return f"{name}: {json.dumps(value, ensure_ascii=False)}"


def build_retry_appendix(attempt_number, validation_result, *, target_cwes=()):
    """Build only the evidence P5 permits for the failed validation stage.

    The caller must already have established that the failed result is actionable.
    The result is bounded to 900 characters and 16 physical lines.
    """
    if type(attempt_number) is not int or attempt_number < 2:
        raise ValueError("retry attempt_number must be an integer >= 2")
    if not isinstance(validation_result, dict) or validation_result.get("ok") is not False:
        return None
    step = validation_result.get("failed_step")
    if step not in _STEPS:
        return None

    evidence = []
    if step == "p2_response_to_candidate":
        code = validation_result.get("error_code")
        message = _tail(validation_result.get("error_message"), limit=240)
        if code:
            evidence.append(_json_line("generation_error_code", _safe(code), limit=180))
        if message:
            evidence.append(_json_line("generation_error", message, limit=260))
    elif step == "git_apply":
        value = _tail(validation_result.get("apply_log"))
        if value:
            evidence.append(_json_line("apply_log_tail", value))
    elif step == "functional":
        value = _tail(validation_result.get("test_output"))
        if value:
            evidence.append(_json_line("test_output_tail", value))
    elif step == "scanner":
        allowed = set(target_cwes)
        findings = validation_result.get("scanner_findings")
        if isinstance(findings, list):
            for finding in findings:
                if not isinstance(finding, dict) or (allowed and finding.get("cwe") not in allowed):
                    continue
                item = {key: finding.get(key) for key in
                        ("file", "line", "cwe", "severity", "rule_id") if finding.get(key) is not None}
                evidence.append(_json_line("remaining_finding", item, limit=220))
                if len(evidence) == 3:
                    break
    elif step == "attack":
        value = _tail(validation_result.get("exploit_output"))
        if value:
            evidence.append(_json_line("attack_output_tail", value))

    lines = [
        f"RETRY FEEDBACK (attempt {attempt_number}; failed step: {step})",
        "Keep the p5-v1 corrected-function response contract.",
        _BEGIN,
        *evidence,
        _END,
    ]
    appendix = "\n".join(lines)
    while len(appendix) > 900 and len(evidence) > 1:
        evidence.pop()
        lines = lines[:3] + evidence + [_END]
        appendix = "\n".join(lines)
    if len(appendix) > 900 or len(lines) > 16:
        return None
    return appendix
