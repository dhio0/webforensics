"""Attacks sent from a logged-in session that wrote no file (D106)."""

from tests.correlate_helpers import ATTACKER, VISITOR, numbered
from webforensics.correlate import correlate
from webforensics.correlate.authattack import AUTH_ATTACK_RULE
from webforensics.models import FileCollection, LogCollection

SQLMAP = {"method": "POST", "ua": "sqlmap/1.8 (https://sqlmap.org)", "size": 3509}
EDITOR = "/admin/index.php?action=save-news"


def session(login: dict, *, attacks: int = 4, attack: dict = SQLMAP, ip: str = ATTACKER,
            target: str = EDITOR) -> LogCollection:
    """A login, one page, `attacks` tool requests and one more request, from one address."""
    rows = [
        (0, "/", {"ip": ip}),
        (60, "/admin/index.php", {"method": "POST", "ip": ip, **login}),
        (120, "/admin/index.php?action=add-news", {"ip": ip, "size": 4266}),
        *[(180 + i, target, {"ip": ip, **attack}) for i in range(attacks)],
        (300, EDITOR, {"method": "POST", "ip": ip, "size": 2597}),
    ]
    return numbered(*rows)


def run(logs: LogCollection):
    return correlate(logs, FileCollection())


def kinds(result) -> list[str]:
    return [e.description.key.removeprefix("timeline.") for e in result.timeline]


def test_attack_tool_after_login_is_a_session_with_its_timeline() -> None:
    result = run(session({"size": 3615}))
    assert kinds(result) == [
        "actor_first_seen", "login_valid_credentials", "attack_session_request",
        "attack_behind_login", "attack_session_request"]
    assert result.iocs.ips == (ATTACKER,)
    attack = result.timeline[3]
    assert attack.description.params["count"] == "4"
    assert [c.line_no for c in attack.citations] == [4, 7]
    lead = next(f for f in result.findings if f.rule_id == AUTH_ATTACK_RULE)
    assert lead.finding_id in attack.finding_ids


def test_no_compromise_and_no_entry_point_are_claimed() -> None:
    result = run(session({"size": 3615}))
    assert result.root_cause is None
    assert result.affected_files == () and result.log_only_files == ()
    assert not any(e.is_root_cause for e in result.timeline)
    reasons = {r.key for r in result.timeline[3].confidence_reasons}
    assert "confidence.attack_outcome_not_visible" in reasons


def test_the_same_requests_without_a_login_stay_background() -> None:
    logs = numbered(*[(180 + i, EDITOR, SQLMAP) for i in range(6)])
    result = run(logs)
    assert result.timeline == () and result.iocs.ips == ()
    assert not any(f.rule_id == AUTH_ATTACK_RULE for f in result.findings)


def test_a_failed_login_is_not_a_session() -> None:
    result = run(session({"status": 403}))
    assert result.timeline == () and result.iocs.ips == ()


def test_two_flagged_requests_are_too_few() -> None:
    result = run(session({"size": 3615}, attacks=2))
    assert result.timeline == () and result.iocs.ips == ()


def test_attacks_answered_with_an_error_or_a_redirect_do_not_count() -> None:
    for status in (302, 403, 404, 500):
        result = run(session({"size": 3615}, attack={**SQLMAP, "status": status}))
        assert result.timeline == (), status


def test_attacks_outside_the_area_behind_the_login_do_not_count() -> None:
    result = run(session({"size": 3615}, target="/search.php?q=1"))
    assert result.timeline == () and result.iocs.ips == ()


def test_another_address_logging_in_does_not_make_the_scanner_a_session() -> None:
    logs = numbered(
        (50, "/admin/index.php", {"method": "POST", "ip": VISITOR, "size": 3615}),
        *[(180 + i, EDITOR, SQLMAP) for i in range(6)])
    result = run(logs)
    assert result.timeline == () and result.iocs.ips == ()


def test_a_long_tool_run_is_one_event() -> None:
    result = run(session({"size": 3615}, attacks=400))
    assert kinds(result).count("attack_behind_login") == 1
    assert len(result.timeline) == 5


def test_a_site_answering_every_url_with_one_page_is_not_a_session() -> None:
    # Organization Y: a scanner "registers" and every probe gets the same 673-byte page.
    same = {"size": 673}
    logs = numbered(
        (0, "/", same), (30, "/1067.php", same),
        (60, "/wp-login.php", {"method": "POST", **same}),
        *[(180 + i, f"/uploads/filemanager/{i}.php?cmd=id", same) for i in range(6)])
    result = run(logs)
    assert result.timeline == () and result.iocs.ips == ()


def test_answers_the_actor_already_got_before_the_login_do_not_count() -> None:
    logs = numbered(
        (0, "/admin/index.php?action=news", {"size": 2595}),  # the login form, not logged in
        (60, "/admin/index.php", {"method": "POST", "size": 3615}),
        *[(180 + i, EDITOR, {**SQLMAP, "size": 2595}) for i in range(6)])
    result = run(logs)
    assert result.timeline == () and result.iocs.ips == ()


def test_a_get_to_a_login_page_is_not_a_login() -> None:
    logs = numbered(
        (60, "/admin/login.php?action=register", {"size": 900}),
        *[(180 + i, EDITOR, SQLMAP) for i in range(6)])
    result = run(logs)
    assert result.timeline == () and result.iocs.ips == ()
