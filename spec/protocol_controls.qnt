// Negative controls: each module reverts ONE rule and must violate the named
// invariant (see README.md for the recorded runs).

// §8.5: a lost status report read as a rejection -> expect `inv_noNumberRebound` to fail.
module ctl_indetAsReject {
  import protocol(
    DEVICES = Set("A", "B"),
    URLS = Set("ssh", "https"),
    REFS = Set("main", "dev"),
    MAX_COMMITS = 4,
    HONEST_HOST = false,
    INDET_AS_REJECT = true,
    COMPACT_BLIND_FORCE = false,
    PIN_PER_URL = false,
    SET_CHANGE_BY_PUSH = false,
    PUSH_RECORDS_BASE = false, PQ_MODE = "off"
  ).* from "./protocol"
}

// §9.4: compaction by plain force-push, no CAS against T -> expect `inv_ackedDurable` to fail.
module ctl_blindForce {
  import protocol(
    DEVICES = Set("A", "B"),
    URLS = Set("ssh", "https"),
    REFS = Set("main", "dev"),
    MAX_COMMITS = 4,
    HONEST_HOST = true,
    INDET_AS_REJECT = false,
    COMPACT_BLIND_FORCE = true,
    PIN_PER_URL = false,
    SET_CHANGE_BY_PUSH = false,
    PUSH_RECORDS_BASE = false, PQ_MODE = "off"
  ).* from "./protocol"
}

// §7.4 / 7h: pins keyed by URL -> expect `inv_noRollbackAccepted` to fail.
module ctl_pinPerUrl {
  import protocol(
    DEVICES = Set("A", "B"),
    URLS = Set("ssh", "https"),
    REFS = Set("main", "dev"),
    MAX_COMMITS = 4,
    HONEST_HOST = false,
    INDET_AS_REJECT = false,
    COMPACT_BLIND_FORCE = false,
    PIN_PER_URL = true,
    SET_CHANGE_BY_PUSH = false,
    PUSH_RECORDS_BASE = false, PQ_MODE = "off"
  ).* from "./protocol"
}

// §9.1: enroll/revoke by a plain push -> expect `inv_oneSetPerGeneration` to fail.
module ctl_setByPush {
  import protocol(
    DEVICES = Set("A", "B"),
    URLS = Set("ssh", "https"),
    REFS = Set("main", "dev"),
    MAX_COMMITS = 4,
    HONEST_HOST = true,
    INDET_AS_REJECT = false,
    COMPACT_BLIND_FORCE = false,
    PIN_PER_URL = false,
    SET_CHANGE_BY_PUSH = true,
    PUSH_RECORDS_BASE = false, PQ_MODE = "off"
  ).* from "./protocol"
}

// §7.4 / 7e: a push records the base's bindings without applying them -> expect `inv_confirmedMeansApplied` to fail.
module ctl_pushRecordsBase {
  import protocol(
    DEVICES = Set("A", "B"),
    URLS = Set("ssh", "https"),
    REFS = Set("main", "dev"),
    MAX_COMMITS = 4,
    HONEST_HOST = true,
    INDET_AS_REJECT = false,
    COMPACT_BLIND_FORCE = false,
    PIN_PER_URL = false,
    SET_CHANGE_BY_PUSH = false,
    PUSH_RECORDS_BASE = true, PQ_MODE = "off"
  ).* from "./protocol"
}

// §5 / 5d: version 3 judged by its `recipient` lines (the first proposal), no stanza
// check -> expect `inv_forgeryOnlyAtTheLimit` and `inv_noGenuineV3ToAttacker` to fail.
module ctl_pqLinesOnly {
  import protocol(
    DEVICES = Set("A", "B"),
    URLS = Set("ssh", "https"),
    REFS = Set("main", "dev"),
    MAX_COMMITS = 4,
    HONEST_HOST = false,
    INDET_AS_REJECT = false,
    COMPACT_BLIND_FORCE = false,
    PIN_PER_URL = false,
    SET_CHANGE_BY_PUSH = false,
    PUSH_RECORDS_BASE = false, PQ_MODE = "noStanzaRule"
  ).* from "./protocol"
}

// §5 / 5e: a repair reads through a version-rule violation -> expect `inv_noGenuineV3ToAttacker` to fail.
module ctl_pqRepairThroughVersion {
  import protocol(
    DEVICES = Set("A", "B"),
    URLS = Set("ssh", "https"),
    REFS = Set("main", "dev"),
    MAX_COMMITS = 4,
    HONEST_HOST = false,
    INDET_AS_REJECT = false,
    COMPACT_BLIND_FORCE = false,
    PIN_PER_URL = false,
    SET_CHANGE_BY_PUSH = false,
    PUSH_RECORDS_BASE = false, PQ_MODE = "repairThroughVersion"
  ).* from "./protocol"
}

// §5 / §7.4: neither the pinned pre-decrypt check nor the format check -> expect
// `inv_forgeryOnlyAtTheLimit` and `inv_noDowngradeAccepted` to fail.
module ctl_pqNoPinnedOrFormat {
  import protocol(
    DEVICES = Set("A", "B"),
    URLS = Set("ssh", "https"),
    REFS = Set("main", "dev"),
    MAX_COMMITS = 4,
    HONEST_HOST = false,
    INDET_AS_REJECT = false,
    COMPACT_BLIND_FORCE = false,
    PIN_PER_URL = false,
    SET_CHANGE_BY_PUSH = false,
    PUSH_RECORDS_BASE = false, PQ_MODE = "noPinnedOrFormat"
  ).* from "./protocol"
}

// Redundancy probe, NOT a control that must fail: only the pinned pre-decrypt check
// removed. The format check and the post-decrypt version rules still stand, and it
// holds (README, finding 6).
module ctl_pqNoPinnedCheck {
  import protocol(
    DEVICES = Set("A", "B"),
    URLS = Set("ssh", "https"),
    REFS = Set("main", "dev"),
    MAX_COMMITS = 4,
    HONEST_HOST = false,
    INDET_AS_REJECT = false,
    COMPACT_BLIND_FORCE = false,
    PIN_PER_URL = false,
    SET_CHANGE_BY_PUSH = false,
    PUSH_RECORDS_BASE = false, PQ_MODE = "noPinnedCheck"
  ).* from "./protocol"
}

// §7.4: only the format check removed -> expect `inv_forgeryOnlyAtTheLimit` and
// `inv_noDowngradeAccepted` to fail, through a URL not bound yet (README, finding 6).
module ctl_pqNoFormatCheck {
  import protocol(
    DEVICES = Set("A", "B"),
    URLS = Set("ssh", "https"),
    REFS = Set("main", "dev"),
    MAX_COMMITS = 4,
    HONEST_HOST = false,
    INDET_AS_REJECT = false,
    COMPACT_BLIND_FORCE = false,
    PIN_PER_URL = false,
    SET_CHANGE_BY_PUSH = false,
    PUSH_RECORDS_BASE = false, PQ_MODE = "noFormatCheck"
  ).* from "./protocol"
}

// §5: the stanza rule weakened to "some stanza is post-quantum" -> expect
// `inv_noGenuineV3ToAttacker` to fail. A forger adds its own post-quantum stanza beside
// a broken classic one; the declared-vs-actual check still refuses it on a read, but a
// repair skips that check and rewrites the vault to the forger's key.
module ctl_pqAnyStanza {
  import protocol(
    DEVICES = Set("A", "B"),
    URLS = Set("ssh", "https"),
    REFS = Set("main", "dev"),
    MAX_COMMITS = 4,
    HONEST_HOST = false,
    INDET_AS_REJECT = false,
    COMPACT_BLIND_FORCE = false,
    PIN_PER_URL = false,
    SET_CHANGE_BY_PUSH = false,
    PUSH_RECORDS_BASE = false, PQ_MODE = "anyStanza"
  ).* from "./protocol"
}
