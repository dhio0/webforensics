"""Attack requests sent from a logged-in session, with no file to start from (D106).

The engine starts from a file. An attack that writes none (SQL injection that reads or
changes the database, a file read through a traversal) leaves it nothing to trace, and the
attack requests end up as one row among the internet's scanners. One thing separates the
two in an access log: scanners do not log in. An address that logged in and then sent
several flagged requests, answered 2xx, to the area behind that login is an attack from
inside a session, by someone who holds credentials.

What this says and does not say:
- it says who attacked, from which login, which endpoints, and what else that session did;
- it does not say the attack worked: POST bodies and response contents are not in an access
  log, so no entry point is claimed and the site is not called compromised;
- an authorised penetration test looks the same.
"""

from dataclasses import dataclass
from datetime import timedelta

from webforensics.correlate import requests as rq
from webforensics.detect import RULESET_VERSION
from webforensics.models import (
    Confidence,
    Finding,
    FindingCategory,
    LogEvent,
    Reason,
    Severity,
    stable_id,
)

AUTH_ATTACK_RULE = "CORR-ATTACK-BEHIND-LOGIN"
# One flagged request from a logged-in user can be a rule matching ordinary admin work
# (a saved text containing SQL words, a path with `../`). A tool or a person probing sends
# several.
MIN_ATTACKS = 3
PAGES_MAX = 20
PAGES_AFTER = timedelta(hours=1)
PATHS_SHOWN = 3


@dataclass(frozen=True)
class AttackSession:
    actor: str
    login: LogEvent
    attacks: tuple[LogEvent, ...]  # flagged requests answered 2xx behind the login
    pages: tuple[LogEvent, ...]  # the session's other requests in that area

    @property
    def paths(self) -> list[str]:
        """Attacked paths, most requests first."""
        counts: dict[str, int] = {}
        for event in self.attacks:
            counts[event.path or ""] = counts.get(event.path or "", 0) + 1
        return sorted(counts, key=lambda p: (-counts[p], p))


def _position(event: LogEvent) -> tuple:
    return (event.ts, event.log_file, event.line_no)


def _attacks_after(index, login: LogEvent, own: list[LogEvent]) -> list[LogEvent]:
    """Flagged requests behind the login whose answer the actor could not get before it.

    Some sites answer 200 with one page to every URL, and a scanner that "logs in" there
    by inference gets that same page for each probe. So an answer counts only when its
    size differs from the login's own answer and from every answer this actor got in the
    area before the login (found on Organization Y's logs, D106)."""
    until = login.ts + timedelta(seconds=index.config.lookback_s)
    seen_without_login = {login.bytes_sent} | {
        e.bytes_sent for e in own
        if _position(e) < _position(login) and rq.shares_area(login.path, e.path)}
    return [
        e for e in own
        if _position(e) > _position(login) and e.ts <= until
        and 200 <= e.status < 300 and index.of(e)
        and e.bytes_sent not in seen_without_login
        and rq.shares_area(login.path, e.path) and not rq.is_login_endpoint(e.path)
    ]


def find_attack_sessions(index, skip: set[str]) -> list[AttackSession]:
    """One session per actor: the first successful login followed by enough attacks.

    `skip` holds actors already tied to a file; their requests are that incident."""
    sessions = []
    for actor in sorted(index.by_actor):
        if actor in skip or not actor:
            continue
        own = index.by_actor[actor]
        for login in own:
            # Credentials are posted; a GET to a login page with a query is not a login here.
            if login.method != "POST" or not index.login_succeeded(login):
                continue
            attacks = _attacks_after(index, login, own)
            if len(attacks) < MIN_ATTACKS:
                continue
            flagged = {e.evidence_id for e in attacks}
            end = attacks[-1].ts + PAGES_AFTER
            pages = [
                e for e in own
                if _position(e) > _position(login) and e.ts <= end
                and e.evidence_id not in flagged and not index.of(e)
                and rq.shares_area(login.path, e.path) and not rq.is_static_asset(e.path)
                and not index.login_failed(e) and not index.login_succeeded(e)
            ]
            sessions.append(AttackSession(actor, login, tuple(attacks),
                                          tuple(pages[-PAGES_MAX:])))
            break
    return sessions


def session_finding(session: AttackSession, index) -> Finding:
    first, last = session.attacks[0], session.attacks[-1]
    rules = sorted({f.rule_id for e in session.attacks for f in index.of(e)})
    return Finding(
        finding_id=stable_id(AUTH_ATTACK_RULE, session.login.evidence_id),
        rule_id=AUTH_ATTACK_RULE, rule_version=RULESET_VERSION,
        category=FindingCategory.EXPLOIT_ATTEMPT, subject=first.evidence_id,
        severity=Severity.HIGH, confidence=Confidence.MEDIUM,
        reasons=(Reason(key=f"finding.{AUTH_ATTACK_RULE}", params={
            "count": str(len(session.attacks)),
            "paths": ", ".join(session.paths[:PATHS_SHOWN]),
            "login": session.login.path or "", "rules": ", ".join(rules)}),),
        citations=(session.login.citation(), first.citation(), last.citation()),
        mitre=("T1190",),
    )
