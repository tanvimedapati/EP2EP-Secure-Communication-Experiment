import ext_auth

ESTABLISHED = "ESTABLISHED"
TERMINATE = "terminate"
REASON_DENIED = "denied : "
REASON_OWN = "own certificate expired"
REASON_PEER = "peer certificate expired"
REASON_DUP = "duplicate session for %s"


def denied_reason(session, local_id, rules, groups, local):
    ok, why = ext_auth.decide(local_id, session["remote_id"], local["deny"], local["allow_only"], rules, groups)
    return None if ok else REASON_DENIED + why


def expired_reason(session, now, own_cert_not_after):
    if own_cert_not_after is not None and own_cert_not_after <= now:
        return REASON_OWN
    peer = session.get("peer_cert_not_after")
    if peer is not None and peer <= now:
        return REASON_PEER
    return None


def started_by(session, local_id):
    return local_id if session["initiator"] else session["remote_id"]


def keeper(group, local_id, remote_id):
    lower = min(local_id, remote_id)
    mine = [s for s in group if started_by(s, local_id) == lower]
    return min(mine or group, key=lambda s: s["established_s"])


def settled(group, grace_s):
    return all(s["established_s"] >= grace_s for s in group)


def plan(sessions, local_id, local, now, own_cert_not_after=None, duplicate_grace_s=0):
    rules = ext_auth.parse_rules(local["rules"])
    groups = {ident: set(names) for ident, names in local["groups"].items()}
    actions = {}
    pairs = {}
    for s in sessions:
        if s["state"] != ESTABLISHED:
            continue
        reason = denied_reason(s, local_id, rules, groups, local) or expired_reason(s, now, own_cert_not_after)
        if reason:
            actions[s["unique_id"]] = reason
        else:
            pairs.setdefault((s["local_id"], s["remote_id"]), []).append(s)
    for (mine, remote_id), group in pairs.items():
        if len(group) < 2 or not settled(group, duplicate_grace_s):
            continue
        keep = keeper(group, mine, remote_id)
        for s in group:
            if s is not keep:
                actions[s["unique_id"]] = REASON_DUP % remote_id
    return [(TERMINATE, uid, why) for uid, why in sorted(actions.items())]
