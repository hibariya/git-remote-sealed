// -*- mode: Bluespec; -*-
// A model of the git-remote-sealed protocol, derived from src/ and docs/ and
// written independently of protocol_core.qnt. It covers more of the protocol than
// that model, but is checked by sampled simulation only. Scope, results and
// findings are in README.md.
module protocol {
  import basicSpells.* from "./basicSpells"

  // ---------------------------------------------------------------------
  // Parameters
  // ---------------------------------------------------------------------

  const DEVICES: Set[str]   // local repositories, each with its own age identity
  const URLS: Set[str]      // aliases of the one host vault (e.g. ssh / https)
  const REFS: Set[str]      // source ref names
  const MAX_COMMITS: int    // bound on source commits created
  const HONEST_HOST: bool   // false: the host may rewrite its branch to anything it holds

  // Negative controls: each one reverts a single rule the code/docs rely on.
  const INDET_AS_REJECT: bool      // §8.5: treat a lost status report as a rejection
  const COMPACT_BLIND_FORCE: bool  // §9.4: plain force-push instead of CAS against T
  const PIN_PER_URL: bool          // §7.4/7h: pins keyed by URL (with first-contact fallback)
  const SET_CHANGE_BY_PUSH: bool   // §9.1: enroll/revoke by a plain push, not a compaction
  const PUSH_RECORDS_BASE: bool    // §7.4/7e: a push records the base's bindings unapplied

  // Format version 3 (post-quantum vaults, FORMAT.md §5, §9.3, §10):
  //   "off"                  keygen / rekey / repair / leak / forge are disabled
  //   "on"                   all of them, every version rule in force
  // and the negative controls, each with ONE layer of the version rules removed:
  //   "noStanzaRule"         the first proposal: a vault "looks post-quantum" when a
  //                          `recipient` line is post-quantum; no stanza check, no
  //                          pre-decrypt check, unlisted (Other) lines allowed
  //   "repairThroughVersion" a repair reads through a version-rule violation
  //   "noPinnedCheck"        no pre-decrypt stanza check, every identity offered
  //   "noFormatCheck"        no §7.4 format check
  //   "noPinnedOrFormat"     neither of the two above
  const PQ_MODE: str

  // ---------------------------------------------------------------------
  // Types
  // ---------------------------------------------------------------------

  type DeviceId = str
  type Url = str
  type RefName = str
  type Commit = int    // a git commit id; content-addressed, so a global table
  type Seq = int       // bundle sequence number (§4.1)
  type Digest = int    // SHA-256 of one bundle ciphertext; fresh per encryption (§10)
  type GenId = int     // one manifest generation = SHA-256 of its ciphertext; 0 = none
  type VaultId = int   // the manifest's `vault` line

  // One `bundle` line of a manifest (chunking and names abstracted away).
  type BundleLine = { digest: Digest, full: bool }

  type GenKind = Init | Push | Compaction | Forged

  // §5 recipient types. Other is any unlisted type (a plugin): only the forger uses
  // it, as a `recipient` line no reader can classify.
  type KeyKind = Classic | PQ | Other

  // One age key pair, named by who holds the identity and its type.
  type Key = { holder: str, kind: KeyKind }

  // A manifest generation, plus the vault commit that carries it.
  type Gen = {
    vault: VaultId,
    format: int,                // the `format` line: 2 or 3
    counter: int,
    seqfloor: int,
    bundles: Seq -> BundleLine,
    refs: RefName -> Commit,
    recipients: Set[Key],       // the `recipient` lines: whom every file is DECLARED encrypted to
    stanzas: Set[Key],          // whom the manifest ciphertext really is encrypted to (its header)
    kind: GenKind,
    base: GenId,                // the tip this write was built on (push parent / CAS `T`)
    lineage: Set[GenId],        // ghost: every generation this one builds on, transitively
    forged: bool,               // ghost: written by the forger, not by a device
  }

  // What the host knows about one bundle ciphertext: what it decrypts to.
  type BundleInfo = {
    contents: Set[Commit],      // objects the bundle carries
    prereqs: Set[Commit],       // commits it requires to already exist
    recipients: Set[Key],       // the set it was encrypted to
  }

  // §7.4: a device's memory of one vault.
  type Pin = {
    vault: VaultId,
    format: int,                // monotone: the version of the last accepted generation
    counter: int,
    digest: GenId,              // the twin-check witness
    seqfloor: int,
    confirmed: Seq -> Digest,   // accepted-and-applied, or own acknowledged writes
    pending: Seq -> Digest,     // own writes of unknown fate (§8.4 binding timing)
  }

  // Pins are keyed by vault identity; the PIN_PER_URL control keys them by URL too.
  type PinKey = { url: Url, vault: VaultId }

  // What the device does to its pin when a verdict arrives.
  type OnReject =
    | KeepPin                    // nothing was saved before the push
    | SavePin(Pin)               // the write's pin_base: withdraw only the new binding

  // A write in flight: step 1 done (read, checks, allocation, PENDING saved),
  // waiting for the host to take it and for the verdict to come back.
  type Upload = {
    url: Url,
    genId: GenId,
    gen: Gen,
    alloc: Seq,                  // 0 = no bundle allocated
    bound: Pin,                  // pin to advance on acknowledgement
    onReject: OnReject,
  }

  type Op = Idle | Uploading(Upload)

  type Device = {
    repo: Set[Commit],           // objects in the local repository
    bindings: Url -> VaultId,    // §7.4: URL -> vault first pinned through it
    pins: PinKey -> Pin,
    op: Op,
    keys: Set[KeyKind],          // the identities in its `sealed.identity` file
  }

  type Reason =
    | EmptyWithPin | CannotDecrypt | VaultMismatch | Rollback | Twin
    | SeqfloorRegression | SequenceRebound | AllocationCollision
    | FetchFirst | NonFastForward | MissingObject | CorruptBundle
    | CannotDecryptBundle | NothingToDo | EmptyVault | EmptySet
    | FormatRegression           // §7.4 format check
    | VersionViolation           // §5 version rules (never repairable)
    | RecipientMismatch          // §5 declared-vs-actual (repairable)

  type Verdict = Acked | Rejected | Indeterminate

  // The last thing that happened: the observable result the CLI would print.
  type Event =
    | NoEvent
    | Accepted({ dev: DeviceId, gen: GenId })
    | Refused({ dev: DeviceId, reason: Reason })
    | Sent({ dev: DeviceId, gen: GenId, kind: GenKind })
    | Outcome({ dev: DeviceId, gen: GenId, verdict: Verdict, landed: bool })
    | Forgot({ dev: DeviceId, url: Url })
    | Rewound({ tip: GenId })
    | KeysChanged({ dev: DeviceId })
    | Leaked({ dev: DeviceId })
    | ForgedTip({ tip: GenId })

  // Ghost: one bundle allocation by a device, and what really happened to it.
  type UploadFate = InFlight | Landed | NotLanded
  type AllocRecord = { dev: DeviceId, vault: VaultId, seq: Seq, digest: Digest, fate: UploadFate }


  // What one step asked of the pin layer (src/pinstore.rs), for model-based testing
  // of that code with quint-connect (tests/mbt_pins.rs). Each variant carries the
  // inputs that come from outside that layer — the generation served, whether its
  // bundles applied, the verdict — and what this model decided, which the test
  // compares with what the code decides. Field names are snake_case because the
  // test binds them as Rust variables.
  type ReadResult = ReadOk | ReadErr(Reason)
  type PinCall =
    | Begin                                                    // the initial state
    | Noop                                                     // outside the pin layer
    | ReadEmpty({ dev: DeviceId, url: Url })                   // refused as EmptyWithPin
    // A read that went no further than the battery (or apply, when `applied` is
    // false); a fetch whose read applied saves its pin.
    | Read({ dev: DeviceId, url: Url, served_id: GenId, served: Gen,
             result: ReadResult, applied: bool })
    // Vault initialization: nothing is saved before the push.
    | InitStart({ dev: DeviceId, url: Url, digest: Digest, written_id: GenId, written: Gen })
    // Step 1 of a push or a compaction. `alloc`: the number allocated, 0 for none,
    // -1 when allocation refused the base (AllocationCollision).
    | WriteStart({ dev: DeviceId, url: Url, compaction: bool, served_id: GenId, served: Gen,
                   alloc: Seq, digest: Digest, written_id: GenId, written: Gen })
    | Deliver({ dev: DeviceId, verdict: Verdict })               // the verdict the writer acts on
    | Forget({ dev: DeviceId, url: Url })

  // A generation a device has pinned (the pin's twin witness pointed at it).
  type Seen = { vault: VaultId, gen: GenId, counter: int }

  // Ghost bookkeeping, never read by the protocol.
  type Ghost = {
    lastEvent: Event,
    acked: Set[GenId],                              // generations acknowledged to their writer
    allocs: Set[AllocRecord],                       // every bundle allocation ever made
    seen: DeviceId -> Set[Seen],                    // generations each device accepted (applied or acked)
    memoryLog: DeviceId -> Set[(VaultId, Seq, Digest)], // every CONFIRMED binding ever held
    rolledBack: bool,                               // a device accepted an older generation
    call: PinCall,                                  // this step, as the pin layer sees it
    // Every acceptance of a forged generation: who, the version its pin recorded
    // before (0 = no pin), and whether it held a classic identity then.
    forgedAccepts: Set[{ dev: DeviceId, pinFormat: int, classic: bool }],
  }

  // The result of §6 steps 1-4 (reader::inspect).
  type Inspection =
    | IEmpty
    | IRefused(Reason)
    | IVault({ genId: GenId, gen: Gen, prev: Option[Pin], nextPin: Pin, offered: Set[Key] })

  type ApplyResult = ApplyOk(Set[Commit]) | ApplyFail(Reason)

  // What a compaction does to the recipient set (compact::SetChange, minus upgrade).
  // Replace is §9.3 (`rekey`): the whole set, the named devices' keys of one kind.
  // Repair is §5's repair: read through a declared-vs-actual mismatch, keep the set.
  type SetChange = Keep | Enroll(DeviceId) | Revoke(DeviceId)
                 | Replace({ devs: Set[DeviceId], kind: KeyKind }) | Repair

  type Objects = {
    parents: Commit -> Set[Commit],
    history: Commit -> Set[Commit],   // ancestors, including the commit itself
    bundles: Digest -> BundleInfo,    // every bundle ciphertext ever made
  }

  type Host = {
    gens: GenId -> Gen,   // every vault commit it ever received, landed or not
    tip: GenId,           // the vault branch; 0 = empty
    // The forger's knowledge, kept here to keep the state at five variables: the
    // classic keys whose recipient leaked and whose X25519 was broken (§10). It can
    // encrypt to them and open what is encrypted to them. Post-quantum keys never leak.
    leaked: Set[Key],
  }

  // ---------------------------------------------------------------------
  // State
  // ---------------------------------------------------------------------

  var host: Host
  var devices: DeviceId -> Device
  var objs: Objects               // content-addressed: commit ancestry, bundle ciphertexts
  var nextId: int                 // fresh ids for commits, digests, generations, vaults
  var ghost: Ghost

  // ---------------------------------------------------------------------
  // Functional layer: small helpers
  // ---------------------------------------------------------------------

  pure def reach(history: Commit -> Set[Commit], tips: Set[Commit]): Set[Commit] =
    tips.fold(Set(), (acc, c) => acc.union(history.get(c)))

  pure def minOf(s: Set[int]): int =
    s.fold(s.fold(0, (a, x) => if (x > a) x else a), (a, x) => if (x < a) x else a)

  pure def restrict(m: Seq -> Digest, ks: Set[Seq]): Seq -> Digest = ks.mapBy(k => m.get(k))

  pure def mergeMap(m: Seq -> Digest, extra: Seq -> Digest): Seq -> Digest =
    extra.keys().fold(m, (acc, k) => acc.put(k, extra.get(k)))

  pure def digestsOf(g: Gen): Seq -> Digest = g.bundles.keys().mapBy(s => g.bundles.get(s).digest)

  pure def confirmedOf(p: Option[Pin]): Seq -> Digest =
    match p { | Some(x) => x.confirmed | None => Map() }

  pure def pendingOf(p: Option[Pin]): Seq -> Digest =
    match p { | Some(x) => x.pending | None => Map() }

  pure def formatOf(p: Option[Pin]): int =
    match p { | Some(x) => x.format | None => 0 }

  // ---------------------------------------------------------------------
  // Functional layer: keys and versions (§5)
  // ---------------------------------------------------------------------

  // The forger's own keys: a post-quantum one, and one of an unlisted type.
  pure val ATTACKER = "X"
  pure val ATTACKER_PQ: Key = { holder: ATTACKER, kind: PQ }
  pure val ATTACKER_OTHER: Key = { holder: ATTACKER, kind: Other }

  pure def keysOf(dev: DeviceId, kinds: Set[KeyKind]): Set[Key] = kinds.map(k => { holder: dev, kind: k })

  // §5 type table: the version a recipient kind is valid for (Other: unlisted).
  pure def versionOfKind(k: KeyKind): int = if (k == PQ) 3 else 2

  pure def countKind(ks: Set[Key], k: KeyKind): int = ks.filter(x => x.kind == k).size()

  // §5: the version rules on a decrypted manifest and its ciphertext's header.
  // §5's stanza rule: EVERY stanza of a version 3 header is post-quantum. The
  // "anyStanza" control weakens it to "some stanza", the shape a forger exploits by
  // adding its own post-quantum stanza beside a broken classic one.
  pure def stanzaRuleHolds(g: Gen, mode: str): bool =
    if (mode == "anyStanza") g.stanzas.exists(k => k.kind == PQ)
    else g.stanzas.forall(k => k.kind == PQ)

  pure def versionOk(g: Gen, mode: str): bool =
    if (mode == "noStanzaRule")
      // The first proposal: a vault is post-quantum when a line says so.
      if (g.format == 3) g.recipients.exists(k => k.kind == PQ)
      else g.recipients.forall(k => k.kind != PQ)
    else if (g.format == 3) and {
      g.recipients != Set(),                         // never pre-recipient
      g.recipients.forall(k => k.kind == PQ),        // only listed version-3 types
      stanzaRuleHolds(g, mode),                      // every stanza post-quantum
    }
    else if (g.format == 2) g.recipients.forall(k => k.kind != PQ) and g.stanzas.forall(k => k.kind != PQ)
    else false

  // §5 declared-vs-actual: stanzas counted by type equal what the lines call for;
  // does not apply when a line is of a type the reader cannot classify.
  pure def declaredMatches(g: Gen): bool =
    g.recipients.exists(k => k.kind == Other) or
    Set(Classic, PQ, Other).forall(k => countKind(g.stanzas, k) == countKind(g.recipients, k))

  // §5: a reader pinned at version 3 offers only version-3 identities.
  pure def offeredKeys(dev: DeviceId, held: Set[KeyKind], pinnedFormat: int, mode: str): Set[Key] = {
    val pinnedCheck = not(Set("noPinnedCheck", "noPinnedOrFormat", "noStanzaRule").contains(mode))
    if (pinnedCheck and pinnedFormat == 3) keysOf(dev, held.filter(k => k == PQ)) else keysOf(dev, held)
  }

  // ---------------------------------------------------------------------
  // Functional layer: the pin (pinstore.rs)
  // ---------------------------------------------------------------------

  // PinStore keys pins by vault identity; the PIN_PER_URL control keys them by URL.
  pure def keyOf(url: Url, vault: VaultId): PinKey =
    if (PIN_PER_URL) { url: url, vault: vault } else { url: "", vault: vault }

  // The pin a read through `url` runs against (reader::inspect_with).
  // Under PIN_PER_URL, first contact through a URL falls back to another URL's pin
  // (the pre-2026-09-05 errata behaviour).
  pure def pinFor(d: Device, url: Url, vault: VaultId): Option[Pin] = {
    val k = keyOf(url, vault)
    if (d.pins.has(k)) Some(d.pins.get(k))
    else d.pins.keys().filter(x => x.vault == vault).fold(None, (acc, x) => Some(d.pins.get(x)))
  }

  // PinStore::save: bind the URL on first save, then store the pin.
  pure def withPin(d: Device, url: Url, p: Pin): Device = {
    ...d,
    bindings: if (d.bindings.has(url)) d.bindings else d.bindings.put(url, p.vault),
    pins: d.pins.put(keyOf(url, p.vault), p),
  }

  pure def hasPinFor(d: Device, vault: VaultId): bool = d.pins.keys().exists(k => k.vault == vault)

  // pinstore::validate_and_advance, the refusal half (§7.4 battery).
  pure def battery(prev: Option[Pin], g: Gen, gid: GenId): Option[Reason] =
    match prev {
      | None => None
      | Some(p) =>
        if (p.vault != g.vault) Some(VaultMismatch)
        else if (g.counter < p.counter) Some(Rollback)
        else if (g.counter == p.counter and gid != p.digest) Some(Twin)
        else if (g.format < p.format and not(Set("noFormatCheck", "noPinnedOrFormat").contains(PQ_MODE)))
          Some(FormatRegression)
        else if (g.seqfloor < p.seqfloor) Some(SeqfloorRegression)
        else if (g.bundles.keys().exists(s => p.confirmed.has(s) and p.confirmed.get(s) != g.bundles.get(s).digest))
          Some(SequenceRebound)
        else None
    }

  // pinstore::resolve_pending: confirm what the line binds to our digest, drop what
  // its seqfloor passed, keep the rest pending.
  pure def promoted(pending: Seq -> Digest, g: Gen): Seq -> Digest =
    restrict(pending, pending.keys().filter(s => g.bundles.has(s) and g.bundles.get(s).digest == pending.get(s)))

  pure def stillPending(pending: Seq -> Digest, g: Gen): Seq -> Digest =
    restrict(pending, pending.keys().filter(s =>
      not(g.bundles.has(s) and g.bundles.get(s).digest == pending.get(s)) and s > g.seqfloor))

  // pinstore::validate_and_advance, the acceptance half. Records EVERY listed binding:
  // callers persist it only after applying (reader::apply) — §7.4 "accepted and applied".
  pure def advance(prev: Option[Pin], g: Gen, gid: GenId): Pin = {
    vault: g.vault,
    format: g.format,
    counter: g.counter,
    digest: gid,
    seqfloor: match prev { | Some(p) => if (p.seqfloor > g.seqfloor) p.seqfloor else g.seqfloor | None => g.seqfloor },
    confirmed: mergeMap(confirmedOf(prev), digestsOf(g)),
    pending: stillPending(pendingOf(prev), g),
  }

  // pinstore::confirm_acked: an acknowledged write burns every pending number at or
  // below the seqfloor it published.
  pure def confirmAcked(p: Pin, publishedSeqfloor: int): Pin = {
    val burned = p.pending.keys().filter(s => s <= publishedSeqfloor)
    { ...p,
      confirmed: mergeMap(p.confirmed, restrict(p.pending, burned)),
      pending: restrict(p.pending, p.pending.keys().exclude(burned)) }
  }

  // writer::advanced_pin: the pin after an acknowledged write of `g`.
  pure def advancedPin(bound: Pin, g: Gen, gid: GenId): Pin = {
    ...bound,
    vault: g.vault,
    format: g.format,
    counter: g.counter,
    digest: gid,
    seqfloor: if (bound.seqfloor > g.seqfloor) bound.seqfloor else g.seqfloor,
  }

  // pinstore::allocate_from: the lowest number >= first this device has not bound.
  // A CONFIRMED hit on the way is a stale base (§8.4 guard, refuse); PENDING is skipped.
  pure def allocate(confirmed: Seq -> Digest, pending: Seq -> Digest, first: Seq): Option[Seq] = {
    val chosen = minOf(first.to(first + pending.keys().size()).filter(s => not(pending.has(s))))
    if (first.to(chosen).exists(s => confirmed.has(s))) None else Some(chosen)
  }

  // ---------------------------------------------------------------------
  // Functional layer: reading (reader.rs)
  // ---------------------------------------------------------------------

  // §6 steps 1-4: empty-vault rule, the pinned pre-decrypt check (§5), decrypt, URL
  // binding, pin battery, version rules (§5), declared-vs-actual (§5). A repair reads
  // through a declared-vs-actual mismatch — and, only in the "repairThroughVersion"
  // control, through the version rules too.
  pure def inspect(dev: DeviceId, d: Device, url: Url, h: Host, repair: bool): Inspection = {
    val bound = d.bindings.has(url)
    if (h.tip == 0) { if (bound) IRefused(EmptyWithPin) else IEmpty }
    else {
      val g = h.gens.get(h.tip)
      val throughVersion = repair and PQ_MODE == "repairThroughVersion"
      // §5: before decrypting, the reader knows the vault only through the URL's binding.
      val knownFormat = if (bound and not(throughVersion)) formatOf(pinFor(d, url, d.bindings.get(url))) else 0
      val pinnedCheck = not(Set("noPinnedCheck", "noPinnedOrFormat", "noStanzaRule").contains(PQ_MODE))
      val offered = offeredKeys(dev, d.keys, knownFormat, PQ_MODE)
      if (pinnedCheck and knownFormat == 3 and not(stanzaRuleHolds(g, PQ_MODE))) IRefused(VersionViolation)
      else if (g.stanzas.intersect(offered) == Set()) IRefused(CannotDecrypt)
      else if (bound and d.bindings.get(url) != g.vault) IRefused(VaultMismatch)
      else {
        val prev = pinFor(d, url, g.vault)
        match battery(prev, g, h.tip) {
          | Some(r) => IRefused(r)
          | None =>
            if (not(throughVersion) and not(versionOk(g, PQ_MODE))) IRefused(VersionViolation)
            else if (not(repair) and not(declaredMatches(g))) IRefused(RecipientMismatch)
            else IVault({ genId: h.tip, gen: g, prev: prev, nextPin: advance(prev, g, h.tip), offered: offered })
        }
      }
    }
  }

  // Bundles `ss` of `g` verify (git bundle verify) when applied in ascending order on `repo`.
  pure def verifies(o: Objects, g: Gen, ss: Set[Seq], repo: Set[Commit]): bool =
    ss.forall(s => {
      val below = ss.filter(t => t < s).fold(repo, (acc, t) => acc.union(o.bundles.get(g.bundles.get(t).digest).contents))
      o.bundles.get(g.bundles.get(s).digest).prereqs.subseteq(below)
    })

  pure def decryptable(o: Objects, g: Gen, ss: Set[Seq], offered: Set[Key]): bool =
    ss.forall(s => o.bundles.get(g.bundles.get(s).digest).recipients.intersect(offered) != Set())

  pure def unpack(o: Objects, g: Gen, ss: Set[Seq], repo: Set[Commit]): Set[Commit] =
    ss.fold(repo, (acc, s) => acc.union(o.bundles.get(g.bundles.get(s).digest).contents))

  // §6 steps 5-6 (reader::apply): skip bundles the memory says were applied; when a
  // verify fails or a ref tip is missing, re-apply the skipped ones; still missing is loud.
  pure def applyGen(o: Objects, g: Gen, remembered: Seq -> Digest, repo: Set[Commit], offered: Set[Key]): ApplyResult = {
    val listed = g.bundles.keys()
    val fresh = listed.filter(s => not(remembered.has(s) and remembered.get(s) == g.bundles.get(s).digest))
    val tips = g.refs.keys().map(r => g.refs.get(r))
    val fast = unpack(o, g, fresh, repo)
    val full = unpack(o, g, listed, repo)
    if (not(decryptable(o, g, fresh, offered))) ApplyFail(CannotDecryptBundle)
    else if (verifies(o, g, fresh, repo) and tips.subseteq(fast)) ApplyOk(fast)
    else if (not(decryptable(o, g, listed, offered))) ApplyFail(CannotDecryptBundle)
    else if (not(verifies(o, g, listed, repo))) ApplyFail(CorruptBundle)
    else if (not(tips.subseteq(full))) ApplyFail(MissingObject)
    else ApplyOk(full)
  }

  // ---------------------------------------------------------------------
  // Functional layer: writing (writer.rs, compact.rs)
  // ---------------------------------------------------------------------

  // §8 step 2 (writer::check_updates) for one update of `ref` to `nv` (None = delete).
  pure def checkUpdate(o: Objects, refs: RefName -> Commit, repo: Set[Commit],
                       ref: RefName, nv: Option[Commit], force: bool): Option[Reason] =
    match nv {
      | None => if (refs.has(ref)) None else Some(NothingToDo)
      | Some(c) =>
        if (refs.has(ref) and refs.get(ref) == c) Some(NothingToDo)
        else if (not(refs.has(ref)) or force) None
        else if (not(repo.contains(refs.get(ref)))) Some(FetchFirst)
        else if (not(o.history.get(c).contains(refs.get(ref)))) Some(NonFastForward)
        else None
    }

  pure def updatedRefs(refs: RefName -> Commit, ref: RefName, nv: Option[Commit]): RefName -> Commit =
    match nv {
      | None => refs.keys().exclude(Set(ref)).mapBy(r => refs.get(r))
      | Some(c) => refs.put(ref, c)
    }

  // §8 step 3: one bundle of the pushed tips, excluding history reachable from any
  // pre-update manifest sha this repository has. Prereqs are the excluded parents.
  pure def bundleFor(o: Objects, tips: Set[Commit], excludes: Set[Commit], encryptedTo: Set[Key]): BundleInfo = {
    val excluded = reach(o.history, excludes)
    val contents = reach(o.history, tips).exclude(excluded)
    { contents: contents,
      prereqs: contents.fold(Set(), (acc, c) => acc.union(o.parents.get(c))).intersect(excluded),
      recipients: encryptedTo }
  }

  // A set and the version it goes with (§5: a writer writes the lowest version the
  // set's types allow; a set change other than §9.3 keeps the version).
  type SetAndVersion = { set: Set[Key], format: int }

  // compact::SetChange applied to the declared set. `held`: which identities each
  // device has, standing for "the user has that device's public key in hand".
  // None = nothing to write (already in effect, or not possible).
  pure def newSet(dev: DeviceId, current: Set[Key], format: int, change: SetChange,
                  held: DeviceId -> Set[KeyKind]): Option[SetAndVersion] = {
    val kind = if (format == 3) PQ else Classic   // the vault's own kind (§9.1)
    match change {
      | Keep => Some({ set: current, format: format })
      | Repair => Some({ set: current, format: format })
      | Enroll(e) =>
        if (not(held.get(e).contains(kind)) or current.contains({ holder: e, kind: kind })) None
        else Some({ set: current.union(Set({ holder: e, kind: kind })), format: format })
      | Revoke(e) =>
        if (current.exists(k => k.holder == e)) Some({ set: current.filter(k => k.holder != e), format: format })
        else None
      | Replace(r) => {
        // §9.3: named in full, one kind, never a lower version, the writer's own key
        // included (the rekey ADR); equal set and version write nothing.
        val s = r.devs.map(e => { holder: e, kind: r.kind })
        val v = versionOfKind(r.kind)
        if (r.kind == Other or not(r.devs.contains(dev)) or r.devs.exists(e => not(held.get(e).contains(r.kind)))
            or v < format or (s == current and v == format)) None
        else Some({ set: s, format: v })
      }
    }
  }

  // ---------------------------------------------------------------------
  // Functional layer: ghost bookkeeping
  // ---------------------------------------------------------------------

  // Record a pin save. `acceptance` marks saves that accept a generation (reads, acks),
  // as opposed to a writer withdrawing its binding after a rejection.
  pure def logPin(gh: Ghost, dev: DeviceId, p: Pin, acceptance: bool): Ghost = {
    val older = gh.seen.get(dev).exists(x => x.vault == p.vault and x.counter > p.counter)
    { ...gh,
      seen: if (acceptance) gh.seen.put(dev, gh.seen.get(dev).union(Set({ vault: p.vault, gen: p.digest, counter: p.counter })))
            else gh.seen,
      memoryLog: gh.memoryLog.put(dev, gh.memoryLog.get(dev).union(p.confirmed.keys().map(s => (p.vault, s, p.confirmed.get(s))))),
      rolledBack: gh.rolledBack or (acceptance and older) }
  }

  // Record an acceptance of a forged generation, with what made it possible.
  pure def noteForged(gh: Ghost, dev: DeviceId, d: Device, g: Gen, prev: Option[Pin]): Ghost =
    if (g.forged)
      { ...gh, forgedAccepts: gh.forgedAccepts.union(Set({ dev: dev, pinFormat: formatOf(prev), classic: d.keys.contains(Classic) })) }
    else gh

  // A device's memory of `vault` is gone (forget, or a withdrawn first contact).
  pure def unlog(gh: Ghost, dev: DeviceId, vault: VaultId): Ghost = {
    ...gh,
    seen: gh.seen.put(dev, gh.seen.get(dev).filter(x => x.vault != vault)),
    memoryLog: gh.memoryLog.put(dev, gh.memoryLog.get(dev).filter(x => x._1 != vault)),
    allocs: gh.allocs.filter(a => not(a.dev == dev and a.vault == vault)),
  }

  // ---------------------------------------------------------------------
  // State machine
  // ---------------------------------------------------------------------

  action init = all {
    host' = { gens: Map(), tip: 0, leaked: Set() },
    // Every device starts with a classic identity only, as every vault today does.
    devices' = DEVICES.mapBy(_ => { repo: Set(), bindings: Map(), pins: Map(), op: Idle, keys: Set(Classic) }),
    objs' = { parents: Map(), history: Map(), bundles: Map() },
    nextId' = 1,
    ghost' = { lastEvent: NoEvent, acked: Set(), allocs: Set(),
               seen: DEVICES.mapBy(_ => Set()), memoryLog: DEVICES.mapBy(_ => Set()),
               rolledBack: false, call: Begin, forgedAccepts: Set() },
  }

  // A command that stops with an error: nothing changes but what the user is told.
  action refuse(dev: DeviceId, r: Reason, call: PinCall): bool = all {
    host' = host, devices' = devices, objs' = objs, nextId' = nextId,
    ghost' = { ...ghost, lastEvent: Refused({ dev: dev, reason: r }), call: call },
  }

  // The pin layer's view of a read refused by `inspect`.
  def refusedRead(dev: DeviceId, url: Url, r: Reason): PinCall =
    if (r == EmptyWithPin) ReadEmpty({ dev: dev, url: url })
    else if (r == CannotDecrypt) Noop
    else Read({ dev: dev, url: url, served_id: host.tip, served: host.gens.get(host.tip),
                result: ReadErr(r), applied: false })

  // A read that passed the battery; `applied` when its pin was saved.
  pure def passedRead(dev: DeviceId, url: Url, genId: GenId, g: Gen, applied: bool): PinCall =
    Read({ dev: dev, url: url, served_id: genId, served: g, result: ReadOk, applied: applied })

  // A branch that cannot fire (the command has nothing to do and writes nothing).
  action disabled: bool = all {
    false,
    host' = host, devices' = devices, objs' = objs, nextId' = nextId, ghost' = ghost,
  }

  // The user commits in the source repository (one parent, or a new root).
  action commit(dev: DeviceId, parent: Option[Commit]): bool = {
    val d = devices.get(dev)
    val c = nextId
    val ps = match parent { | Some(p) => Set(p) | None => Set() }
    all {
      objs.parents.keys().size() < MAX_COMMITS,
      ps.subseteq(d.repo),
      host' = host,
      devices' = devices.put(dev, { ...d, repo: d.repo.union(Set(c)) }),
      objs' = { ...objs, parents: objs.parents.put(c, ps),
                history: objs.history.put(c, reach(objs.history, ps).union(Set(c))) },
      nextId' = nextId + 1,
      ghost' = { ...ghost, call: Noop },
    }
  }

  // Step 1 of a write, shared by push and compaction: register the new bundle (if
  // any), save the PENDING binding when there is one, and go in flight.
  action send(dev: DeviceId, d: Device, up: Upload, info: BundleInfo, digest: Digest, ids: int,
              call: PinCall): bool = {
    val saved = up.alloc > 0 and up.onReject != KeepPin
    all {
      host' = host,
      devices' = devices.put(dev, { ...(if (saved) withPin(d, up.url, up.bound) else d), op: Uploading(up) }),
      objs' = if (up.alloc > 0) { ...objs, bundles: objs.bundles.put(digest, info) } else objs,
      nextId' = nextId + ids,
      ghost' = {
        val g1 = if (saved) logPin(ghost, dev, up.bound, false) else ghost
        { ...g1,
          lastEvent: Sent({ dev: dev, gen: up.genId, kind: up.gen.kind }),
          call: call,
          allocs: if (up.alloc > 0)
                    g1.allocs.union(Set({ dev: dev, vault: up.gen.vault, seq: up.alloc, digest: digest, fate: InFlight }))
                  else g1.allocs }
      },
    }
  }

  // §8 against an empty remote: initialize the vault (writer::attempt_init).
  // Nothing is bound before the push (note 8d).
  action initWrite(dev: DeviceId, d: Device, url: Url, ref: RefName, c: Commit): bool = {
    val digest = nextId
    val genId = nextId + 1
    val vault = nextId + 2
    // The rekey ADR: with both kinds held, a new vault starts post-quantum.
    val own = { holder: dev, kind: if (d.keys.contains(PQ)) PQ else Classic }
    val format = versionOfKind(own.kind)
    val gen = { vault: vault, format: format, counter: 1, seqfloor: 1,
                bundles: Map(1 -> { digest: digest, full: true }), refs: Map(ref -> c),
                recipients: Set(own), stanzas: Set(own), kind: Init, base: 0, lineage: Set(), forged: false }
    val bound = { vault: vault, format: format, counter: 1, digest: genId, seqfloor: 1,
                  confirmed: Map(1 -> digest), pending: Map() }
    send(dev, d, { url: url, genId: genId, gen: gen, alloc: 1, bound: bound, onReject: KeepPin },
         bundleFor(objs, Set(c), Set(), Set(own)), digest, 3,
         InitStart({ dev: dev, url: url, digest: digest, written_id: genId, written: gen }))
  }

  // §8 steps 2-4 against an existing vault (writer::attempt_incremental).
  action incrementalWrite(dev: DeviceId, d: Device, url: Url, ref: RefName, nv: Option[Commit],
                          force: bool, genId: GenId, g: Gen, prev: Option[Pin], nextPin: Pin): bool = {
    val tips = match nv { | Some(c) => Set(c) | None => Set() }
    val info = bundleFor(objs, tips, g.refs.keys().map(r => g.refs.get(r)).intersect(d.repo), g.recipients)
    val needsBundle = info.contents != Set()
    // The pin the write builds on: the battery's result, but with this device's own
    // memory only — the base's bundles were read, not applied (§7.4).
    val base = { ...nextPin,
                 confirmed: if (PUSH_RECORDS_BASE) nextPin.confirmed
                            else mergeMap(confirmedOf(prev), promoted(pendingOf(prev), g)),
                 pending: stillPending(pendingOf(prev), g) }
    val seq = if (needsBundle) allocate(base.confirmed, base.pending, g.seqfloor + 1) else Some(0)
    match checkUpdate(objs, g.refs, d.repo, ref, nv, force) {
      | Some(r) => if (r == NothingToDo) disabled else refuse(dev, r, passedRead(dev, url, genId, g, false))
      | None => match seq {
        | None => refuse(dev, AllocationCollision,
                         WriteStart({ dev: dev, url: url, compaction: false, served_id: genId, served: g,
                                      alloc: -1, digest: 0, written_id: 0, written: g }))
        | Some(s) => {
          val digest = nextId
          val newId = if (needsBundle) nextId + 1 else nextId
          // §8: every file, the manifest included, is encrypted to the declared set.
          val gen = { ...g,
                      counter: g.counter + 1,
                      seqfloor: if (needsBundle) s else g.seqfloor,
                      bundles: if (needsBundle) g.bundles.put(s, { digest: digest, full: g.bundles.keys() == Set() })
                               else g.bundles,
                      refs: updatedRefs(g.refs, ref, nv),
                      stanzas: g.recipients,
                      kind: Push, base: genId, lineage: g.lineage.union(Set(genId)), forged: false }
          val bound = if (needsBundle) { ...base, pending: base.pending.put(s, digest) } else base
          send(dev, d, { url: url, genId: newId, gen: gen, alloc: s, bound: bound,
                         onReject: if (needsBundle) SavePin(base) else KeepPin },
               info, digest, if (needsBundle) 2 else 1,
               WriteStart({ dev: dev, url: url, compaction: false, served_id: genId, served: g,
                            alloc: s, digest: if (needsBundle) digest else 0, written_id: newId, written: gen }))
        }
      }
    }
  }

  // `git push` through `url`: one ref update, possibly forced.
  action startPush(dev: DeviceId, url: Url, ref: RefName, nv: Option[Commit], force: bool): bool = {
    val d = devices.get(dev)
    all {
      d.op == Idle,
      match inspect(dev, d, url, host, false) {
        | IEmpty => match nv {
          | Some(c) => initWrite(dev, d, url, ref, c)
          | None => disabled   // deleting on an empty vault writes nothing
        }
        | IRefused(r) => refuse(dev, r, refusedRead(dev, url, r))
        | IVault(v) => incrementalWrite(dev, d, url, ref, nv, force, v.genId, v.gen, v.prev, v.nextPin)
      },
    }
  }

  // The host takes the upload (or it never arrives), lands it iff the branch is where
  // the writer left it, and a verdict reaches the writer — or does not (§8.5).
  action deliver(dev: DeviceId, arrived: bool, verdict: Verdict): bool = {
    val d = devices.get(dev)
    match d.op {
      | Idle => disabled
      | Uploading(up) => {
        val casOk = if (up.gen.kind == Compaction and COMPACT_BLIND_FORCE) true else host.tip == up.gen.base
        val landed = arrived and casOk
        val possible = if (landed) Set(Acked, Indeterminate)
                       else if (arrived) Set(Rejected, Indeterminate)
                       else Set(Indeterminate)
        val believed = if (verdict == Indeterminate and INDET_AS_REJECT) Rejected else verdict
        val idle = { ...d, op: Idle }
        val ackPin = advancedPin(confirmAcked(up.bound, up.gen.seqfloor), up.gen, up.genId)
        val fated = { ...ghost,
                      lastEvent: Outcome({ dev: dev, gen: up.genId, verdict: verdict, landed: landed }),
                      call: Deliver({ dev: dev, verdict: believed }),
                      allocs: ghost.allocs.map(a =>
                        if (a.dev == dev and a.seq == up.alloc and a.vault == up.gen.vault and a.fate == InFlight)
                          { ...a, fate: if (landed) Landed else NotLanded }
                        else a) }
        all {
          possible.contains(verdict),
          host' = { ...host,
                    gens: if (arrived) host.gens.put(up.genId, up.gen) else host.gens,
                    tip: if (landed) up.genId else host.tip },
          objs' = objs,
          nextId' = nextId,
          if (believed == Acked) all {
            devices' = devices.put(dev, withPin(idle, up.url, ackPin)),
            ghost' = { ...logPin(fated, dev, ackPin, true), acked: fated.acked.union(Set(up.genId)) },
          } else if (believed == Rejected) {
            match up.onReject {
              | KeepPin => all { devices' = devices.put(dev, idle), ghost' = fated }
              | SavePin(x) => all {
                devices' = devices.put(dev, withPin(idle, up.url, x)),
                ghost' = logPin(fated, dev, x, false),
              }
            }
          } else all {
            // Indeterminate: the PENDING binding stays exactly as saved.
            devices' = devices.put(dev, idle),
            ghost' = fated,
          },
        }
      }
    }
  }

  // `git fetch` through `url`: §6 end to end; the pin is persisted only after apply.
  action fetch(dev: DeviceId, url: Url): bool = {
    val d = devices.get(dev)
    all {
      d.op == Idle,
      match inspect(dev, d, url, host, false) {
        | IEmpty => disabled   // an empty vault reads as no refs: nothing changes
        | IRefused(r) => refuse(dev, r, refusedRead(dev, url, r))
        | IVault(v) => match applyGen(objs, v.gen, confirmedOf(v.prev), d.repo, v.offered) {
          | ApplyFail(r) => refuse(dev, r, passedRead(dev, url, v.genId, v.gen, false))
          | ApplyOk(repo) => all {
            host' = host,
            devices' = devices.put(dev, withPin({ ...d, repo: repo }, url, v.nextPin)),
            objs' = objs,
            nextId' = nextId,
            ghost' = { ...noteForged(logPin(ghost, dev, v.nextPin, true), dev, d, v.gen, v.prev),
                       lastEvent: Accepted({ dev: dev, gen: v.genId }),
                       call: passedRead(dev, url, v.genId, v.gen, true) },
          }
        }
      },
    }
  }

  // §9 compaction through `url` (compact::compact): read AND apply (persisting the
  // read's pin), one `-full` bundle of every ref at an allocated number — or, with no
  // refs, a manifest-only generation — to be CAS-pushed against the tip just read.
  // §9.1: enroll/revoke are compactions whose manifest carries the new set.
  action startCompact(dev: DeviceId, url: Url, change: SetChange): bool = {
    val d = devices.get(dev)
    val repair = change == Repair
    all {
      d.op == Idle,
      // The new set changes and repair exist only with format version 3 modelled.
      PQ_MODE != "off" or match change { | Replace(_) => false | Repair => false | _ => true },
      match inspect(dev, d, url, host, repair) {
        | IEmpty => disabled   // `compact` on an empty vault: an error, nothing to see
        | IRefused(r) => refuse(dev, r, refusedRead(dev, url, r))
        | IVault(v) => match newSet(dev, v.gen.recipients, v.gen.format, change, devices.keys().mapBy(e => devices.get(e).keys)) {
          | None => disabled   // the change is already in effect: nothing written
          | Some(target) =>
            if (target.set == Set()) refuse(dev, EmptySet, passedRead(dev, url, v.genId, v.gen, false))
            else match applyGen(objs, v.gen, confirmedOf(v.prev), d.repo, v.offered) {
              | ApplyFail(r) => refuse(dev, r, passedRead(dev, url, v.genId, v.gen, false))
              | ApplyOk(repo) => compactWrite(dev, withPin({ ...d, repo: repo }, url, v.nextPin),
                                              url, change, target, v.genId, v.gen, v.nextPin,
                                              noteForged(ghost, dev, d, v.gen, v.prev))
            }
        }
      },
    }
  }

  action compactWrite(dev: DeviceId, d: Device, url: Url, change: SetChange, target: SetAndVersion,
                      genId: GenId, g: Gen, pinBase: Pin, gh: Ghost): bool = {
    val newRecipients = target.set
    val readGhost = logPin(gh, dev, pinBase, true)
    val hasRefs = g.refs.keys() != Set()
    val byPush = SET_CHANGE_BY_PUSH and change != Keep
    val seq = if (hasRefs and not(byPush)) allocate(pinBase.confirmed, pinBase.pending, g.seqfloor + 1) else Some(0)
    match seq {
      | None => all {
        // allocation refused after the read was applied and persisted
        host' = host, devices' = devices.put(dev, d), objs' = objs, nextId' = nextId,
        ghost' = { ...readGhost, lastEvent: Refused({ dev: dev, reason: AllocationCollision }),
                   call: WriteStart({ dev: dev, url: url, compaction: true, served_id: genId, served: g,
                                      alloc: -1, digest: 0, written_id: 0, written: g }) },
      }
      | Some(s) => {
        val digest = nextId
        val newId = if (s > 0) nextId + 1 else nextId
        val info = { contents: reach(objs.history, g.refs.keys().map(r => g.refs.get(r))),
                     prereqs: Set(), recipients: newRecipients }
        val gen = if (byPush)
                    // Negative control: the set changes by a manifest-only push; the
                    // bundles stay encrypted to the old set.
                    { ...g, counter: g.counter + 1, recipients: newRecipients, stanzas: newRecipients,
                      format: target.format, kind: Push,
                      base: genId, lineage: g.lineage.union(Set(genId)), forged: false }
                  else
                    { ...g, counter: g.counter + 1,
                      seqfloor: if (s > 0) s else g.seqfloor,
                      bundles: if (s > 0) Map(s -> { digest: digest, full: true }) else Map(),
                      refs: if (s > 0) g.refs else Map(),
                      recipients: newRecipients, stanzas: newRecipients, format: target.format,
                      kind: Compaction,
                      base: genId, lineage: g.lineage.union(Set(genId)), forged: false }
        val bound = if (s > 0) { ...pinBase, pending: pinBase.pending.put(s, digest) } else pinBase
        all {
          host' = host,
          devices' = devices.put(dev, { ...(if (s > 0) withPin(d, url, bound) else d),
                                        op: Uploading({ url: url, genId: newId, gen: gen, alloc: s, bound: bound,
                                                        onReject: if (s > 0) SavePin(pinBase) else KeepPin }) }),
          objs' = if (s > 0) { ...objs, bundles: objs.bundles.put(digest, info) } else objs,
          nextId' = if (s > 0) nextId + 2 else nextId + 1,
          ghost' = {
            val g1 = if (s > 0) logPin(readGhost, dev, bound, false) else readGhost
            { ...g1,
              lastEvent: Sent({ dev: dev, gen: newId, kind: gen.kind }),
              call: WriteStart({ dev: dev, url: url, compaction: true, served_id: genId, served: g,
                                 alloc: s, digest: if (s > 0) digest else 0, written_id: newId, written: gen }),
              allocs: if (s > 0)
                        g1.allocs.union(Set({ dev: dev, vault: g.vault, seq: s, digest: digest, fate: InFlight }))
                      else g1.allocs }
          },
        }
      }
    }
  }

  // §7.5 `forget` for one URL (PinStore::forget_url): drop its binding; drop the
  // vault's pin only when no other URL of this repository is bound to that vault.
  action forget(dev: DeviceId, url: Url): bool = {
    val d = devices.get(dev)
    val vault = d.bindings.get(url)
    val bindings = d.bindings.keys().exclude(Set(url)).mapBy(u => d.bindings.get(u))
    val othersBound = bindings.keys().exists(u => bindings.get(u) == vault)
    val pins = if (not(othersBound)) d.pins.keys().filter(k => k.vault != vault).mapBy(k => d.pins.get(k))
               else d.pins.keys().exclude(Set({ url: url, vault: vault })).mapBy(k => d.pins.get(k))
    val after = { ...d, bindings: bindings, pins: pins }
    all {
      d.op == Idle,
      d.bindings.has(url),
      host' = host,
      devices' = devices.put(dev, after),
      objs' = objs,
      nextId' = nextId,
      ghost' = { ...(if (hasPinFor(after, vault)) ghost else unlog(ghost, dev, vault)),
                 lastEvent: Forgot({ dev: dev, url: url }), call: Forget({ dev: dev, url: url }) },
    }
  }

  // `git-remote-sealed keygen`: the device adds a post-quantum identity to its file.
  action keygen(dev: DeviceId): bool = {
    val d = devices.get(dev)
    all {
      PQ_MODE != "off",
      not(d.keys.contains(PQ)),
      host' = host, objs' = objs, nextId' = nextId,
      devices' = devices.put(dev, { ...d, keys: d.keys.union(Set(PQ)) }),
      ghost' = { ...ghost, lastEvent: KeysChanged({ dev: dev }), call: Noop },
    }
  }

  // The user deletes the classic identity once the device has a post-quantum one (§10).
  action dropClassic(dev: DeviceId): bool = {
    val d = devices.get(dev)
    all {
      PQ_MODE != "off",
      d.keys.contains(PQ), d.keys.contains(Classic),
      host' = host, objs' = objs, nextId' = nextId,
      devices' = devices.put(dev, { ...d, keys: d.keys.exclude(Set(Classic)) }),
      ghost' = { ...ghost, lastEvent: KeysChanged({ dev: dev }), call: Noop },
    }
  }

  // §10: a classic recipient leaks and its X25519 is broken. Whether the device still
  // holds the identity does not matter: the key existed, and old files used it.
  action leak(dev: DeviceId): bool = {
    val k = { holder: dev, kind: Classic }
    all {
      PQ_MODE != "off",
      not(host.leaked.contains(k)),
      host' = { ...host, leaked: host.leaked.union(Set(k)) },
      devices' = devices, objs' = objs, nextId' = nextId,
      ghost' = { ...ghost, lastEvent: Leaked({ dev: dev }), call: Noop },
    }
  }

  // The forger, acting as (or through) a malicious host: a generation built on what it
  // knows of `t`, encrypted to `s` — at least one leaked classic key, and maybe its own
  // post-quantum key beside them (age refuses to mix them; a forger writes bytes) —
  // declaring version `f` and any
  // `recipient` lines `decl` it likes, with a fresh `-full` bundle, published as the tip.
  // The vault identity and the refs are an over-approximation: a forger who could open
  // an older generation knows both.
  action forge(t: GenId, f: int, s: Set[Key], decl: Set[Key]): bool = {
    val g0 = host.gens.get(t)
    val digest = nextId
    val newId = nextId + 1
    val top = host.gens.values().fold(0, (a, g) => if (g.counter > a) g.counter else a)
    val seq = g0.seqfloor + 1
    val gen = { vault: g0.vault, format: f, counter: top + 1, seqfloor: seq,
                bundles: Map(seq -> { digest: digest, full: true }), refs: g0.refs,
                recipients: decl, stanzas: s, kind: Forged, base: t,
                lineage: g0.lineage.union(Set(t)), forged: true }
    all {
      PQ_MODE != "off",
      not(HONEST_HOST),
      host.gens.has(t),
      s.intersect(host.leaked) != Set(),
      s.subseteq(host.leaked.union(Set(ATTACKER_PQ))),
      host' = { ...host, gens: host.gens.put(newId, gen), tip: newId },
      devices' = devices,
      objs' = { ...objs, bundles: objs.bundles.put(digest,
                  { contents: reach(objs.history, g0.refs.keys().map(r => g0.refs.get(r))),
                    prereqs: Set(), recipients: s }) },
      nextId' = nextId + 2,
      ghost' = { ...ghost, lastEvent: ForgedTip({ tip: newId }), call: Noop },
    }
  }

  // A malicious host rewrites its branch to any vault commit it holds, or empties it.
  // Every other attack in the threat model is a consequence: replay, rollback, fork
  // (serving different tips at different times), whole-vault substitution.
  action rewind(t: GenId): bool = all {
    not(HONEST_HOST),
    t == 0 or host.gens.has(t),
    t != host.tip,
    host' = { ...host, tip: t },
    devices' = devices, objs' = objs, nextId' = nextId,
    ghost' = { ...ghost, lastEvent: Rewound({ tip: t }), call: Noop },
  }

  action step = {
    nondet dev = DEVICES.oneOf()
    nondet url = URLS.oneOf()
    nondet ref = REFS.oneOf()
    nondet force = Set(true, false).oneOf()
    nondet arrived = Set(true, false).oneOf()
    nondet verdict = Set(Acked, Rejected, Indeterminate).oneOf()
    val repo = devices.get(dev).repo
    nondet parent = Set(None).union(repo.map(c => Some(c))).oneOf()
    nondet nv = Set(None).union(repo.map(c => Some(c))).oneOf()
    nondet other = DEVICES.oneOf()
    nondet devs = DEVICES.powerset().oneOf()
    nondet kind = Set(Classic, PQ).oneOf()
    nondet change = Set(Keep, Enroll(other), Revoke(other), Replace({ devs: devs, kind: kind }), Repair).oneOf()
    nondet t = host.gens.keys().union(Set(0)).oneOf()
    nondet f = Set(2, 3).oneOf()
    nondet leakedPart = host.leaked.powerset().oneOf()
    nondet ownPq = Set(true, false).oneOf()
    val s = if (ownPq) leakedPart.union(Set(ATTACKER_PQ)) else leakedPart
    nondet decl = Set(s, s.union(Set(ATTACKER_PQ)), s.union(Set(ATTACKER_OTHER)),
                      s.union(Set({ holder: other, kind: Classic })),
                      Set(ATTACKER_PQ), Set(ATTACKER_PQ, ATTACKER_OTHER)).oneOf()
    any {
      commit(dev, parent),
      startPush(dev, url, ref, nv, force),
      deliver(dev, arrived, verdict),
      fetch(dev, url),
      startCompact(dev, url, change),
      forget(dev, url),
      rewind(t),
      keygen(dev),
      dropClassic(dev),
      leak(dev),
      forge(t, f, s, decl),
    }
  }

  // ---------------------------------------------------------------------
  // Witnesses (reachability; pass to `quint run --witnesses`)
  // ---------------------------------------------------------------------

  pure def isSent(e: Event, k: GenKind): bool = match e { | Sent(x) => x.kind == k | _ => false }
  pure def isOutcome(e: Event, v: Verdict, l: bool): bool =
    match e { | Outcome(x) => x.verdict == v and x.landed == l | _ => false }
  pure def isRefused(e: Event, r: Reason): bool = match e { | Refused(x) => x.reason == r | _ => false }
  pure def isAccepted(e: Event): bool = match e { | Accepted(_) => true | _ => false }

  val w_committed: bool = objs.parents.keys().size() >= 2
  val w_rewound: bool = match ghost.lastEvent { | Rewound(_) => true | _ => false }
  val w_vaultInitialized: bool = host.tip != 0
  val w_pushSent: bool = isSent(ghost.lastEvent, Push)
  val w_pushAcked: bool = isOutcome(ghost.lastEvent, Acked, true) and host.gens.get(host.tip).kind == Push
  val w_rejected: bool = isOutcome(ghost.lastEvent, Rejected, false)
  val w_lostAck: bool = isOutcome(ghost.lastEvent, Indeterminate, true)
  val w_readAccepted: bool = isAccepted(ghost.lastEvent)
  val w_notARecipient: bool = isRefused(ghost.lastEvent, CannotDecrypt)
  val w_nonFastForward: bool = isRefused(ghost.lastEvent, NonFastForward)
  val w_compacted: bool = isOutcome(ghost.lastEvent, Acked, true) and host.gens.get(host.tip).kind == Compaction
  val w_enrolledReads: bool = match ghost.lastEvent {
    | Accepted(x) => not(host.gens.values().exists(g => g.kind == Init and g.recipients.exists(k => k.holder == x.dev)))
    | _ => false }
  val w_zeroRefCompaction: bool = host.tip != 0 and host.gens.get(host.tip).kind == Compaction
                                  and host.gens.get(host.tip).bundles.keys() == Set()
  // §4.1: the first push after a zero-ref compaction is labelled -full.
  val w_fullAfterEmpty: bool = host.gens.values().exists(g => g.kind == Push and
                                 host.gens.get(g.base).bundles.keys() == Set() and
                                 g.bundles.keys().exists(s => g.bundles.get(s).full))
  val w_forgot: bool = match ghost.lastEvent { | Forgot(_) => true | _ => false }
  val w_revokedLockedOut: bool = isRefused(ghost.lastEvent, CannotDecrypt) and match ghost.lastEvent {
    | Refused(x) => host.gens.values().exists(g => g.recipients.exists(k => k.holder == x.dev)) | _ => false }
  // Each check of the §7.4 battery fires (malicious host).
  val w_rollbackRefused: bool = isRefused(ghost.lastEvent, Rollback)
  val w_twinRefused: bool = isRefused(ghost.lastEvent, Twin)
  val w_seqfloorRefused: bool = isRefused(ghost.lastEvent, SeqfloorRegression)
  val w_reboundRefused: bool = isRefused(ghost.lastEvent, SequenceRebound)
  val w_vaultSwapRefused: bool = isRefused(ghost.lastEvent, VaultMismatch)
  val w_emptyWithPinRefused: bool = isRefused(ghost.lastEvent, EmptyWithPin)
  val w_staleBaseRefused: bool = isRefused(ghost.lastEvent, AllocationCollision)
  // §8.4: a push skipped a pending number (its allocation is above seqfloor + 1).
  val w_pendingSkipped: bool = match ghost.lastEvent {
    | Sent(x) => x.kind != Init and host.gens.has(host.tip) and ghost.allocs.exists(a =>
        a.fate == InFlight and a.seq > host.gens.get(host.tip).seqfloor + 1)
    | _ => false }
  val w_pendingHeld: bool = DEVICES.exists(d => devices.get(d).pins.keys().exists(k =>
    devices.get(d).pins.get(k).pending.keys().size() > 0 and devices.get(d).op == Idle))

  // Format version 3.
  val w_keygen: bool = DEVICES.exists(d => devices.get(d).keys.contains(PQ))
  val w_classicDropped: bool = DEVICES.exists(d => devices.get(d).keys == Set(PQ))
  val w_v3Init: bool = host.gens.values().exists(g => g.kind == Init and g.format == 3)
  // §9.3: a genuine compaction moved a version-2 vault to version 3.
  val w_rekeyed: bool = host.gens.values().exists(g =>
    not(g.forged) and g.kind == Compaction and g.format == 3 and host.gens.get(g.base).format == 2)
  val w_v3Accepted: bool = match ghost.lastEvent {
    | Accepted(x) => host.gens.get(x.gen).format == 3 | _ => false }
  val w_leaked: bool = host.leaked != Set()
  val w_forged: bool = match ghost.lastEvent { | ForgedTip(_) => true | _ => false }
  val w_mixedForged: bool = match ghost.lastEvent {
    | ForgedTip(x) => host.gens.get(x.tip).stanzas.contains(ATTACKER_PQ)
    | _ => false
  }
  val w_versionRefused: bool = isRefused(ghost.lastEvent, VersionViolation)
  val w_formatRegressionRefused: bool = isRefused(ghost.lastEvent, FormatRegression)
  val w_mismatchRefused: bool = isRefused(ghost.lastEvent, RecipientMismatch)
  // The documented limit (§10): a device without a version-3 pin that still holds a
  // classic identity accepts a forgery. Reachable on purpose.
  val w_forgeryAtLimit: bool = ghost.forgedAccepts != Set()
  // A repair rewrote a forged generation (allowed only when it breaks no version rule).
  val w_repairedForgery: bool = host.gens.values().exists(g =>
    not(g.forged) and g.kind == Compaction and host.gens.get(g.base).forged)

  // ---------------------------------------------------------------------
  // Invariants
  // ---------------------------------------------------------------------

  def gen(id: GenId): Gen = host.gens.get(id)
  def contentsOf(g: Gen, ss: Set[Seq]): Set[Commit] =
    ss.fold(Set(), (acc, s) => acc.union(objs.bundles.get(g.bundles.get(s).digest).contents))
  // Every generation that has ever been on the branch under an honest host.
  val truth: Set[GenId] = if (host.tip == 0) Set() else gen(host.tip).lineage.union(Set(host.tip))

  // --- every generation any writer produced (both host modes) ---

  // §7.2: seqfloor >= every listed sequence number, and numbers start at 1.
  val inv_seqfloorCoversBundles: bool = host.gens.values().forall(g =>
    g.bundles.keys().forall(s => 1 <= s and s <= g.seqfloor))

  // §4.1 / §7.2: a nonempty bundle list is -full at its lowest number, and only there.
  val inv_rootedAtLowest: bool = host.gens.values().forall(g =>
    g.bundles.keys().forall(s => g.bundles.get(s).full iff s == minOf(g.bundles.keys())))

  // §4.3: every bundle's prerequisites are carried by lower-numbered bundles of the
  // same generation, so applying in ascending order never fails a prerequisite check.
  val inv_prereqClosure: bool = host.gens.values().forall(g =>
    g.bundles.keys().forall(s =>
      objs.bundles.get(g.bundles.get(s).digest).prereqs.subseteq(contentsOf(g, g.bundles.keys().filter(t => t < s)))))

  // §6.6: the bundles of a generation carry the whole history of every ref it lists.
  val inv_refsClosed: bool = host.gens.values().forall(g =>
    g.refs.keys().forall(r => objs.history.get(g.refs.get(r)).subseteq(contentsOf(g, g.bundles.keys()))))

  // §5: every file of a generation is encrypted to exactly its recipient set.
  // (A forged generation is the forger's: it declares what it likes, and a device that
  // accepted one at the documented limit builds on its bundles. §5's reader checks are
  // what has to stop it; see the version-3 invariants below.)
  val inv_oneSetPerGeneration: bool = host.gens.values().forall(g => not(tainted(g)) implies and {
    g.recipients != Set(),
    g.stanzas == g.recipients,
    g.bundles.keys().forall(s => objs.bundles.get(g.bundles.get(s).digest).recipients == g.recipients),
  })

  // §5 / §9.1: a push carries its base's set unchanged; only a compaction changes it.
  val inv_setChangesOnlyByCompaction: bool = host.gens.values().forall(g =>
    g.kind == Push implies g.recipients == gen(g.base).recipients)

  // --- every device (both host modes) ---

  // The local repository never has a commit without its ancestors.
  val inv_repoConnected: bool = DEVICES.forall(d =>
    devices.get(d).repo.forall(c => objs.history.get(c).subseteq(devices.get(d).repo)))

  // §7.4 / 7e: a CONFIRMED binding means its bundle's objects are in the repository —
  // which is what makes reader::apply's skip sound.
  val inv_confirmedMeansApplied: bool = DEVICES.forall(d => {
    val dv = devices.get(d)
    dv.pins.keys().forall(k => {
      val p = dv.pins.get(k)
      p.confirmed.keys().forall(s => objs.bundles.get(p.confirmed.get(s)).contents.subseteq(dv.repo))
    })
  })

  // Every CONFIRMED number is at or below the pin's seqfloor, and every PENDING one
  // above the seqfloor of the generation it was allocated on. With the battery's
  // seqfloor check this makes the §8.4 guard's CONFIRMED branch (8b) unreachable:
  // a base that passed has seqfloor >= pin.seqfloor >= every confirmed number.
  val inv_confirmedWithinSeqfloor: bool = DEVICES.forall(d => {
    val dv = devices.get(d)
    dv.pins.keys().forall(k => dv.pins.get(k).confirmed.keys().forall(s => s <= dv.pins.get(k).seqfloor))
  })

  // §7.4: a device never holds two CONFIRMED digests for one number (reset by forget).
  val inv_memoryNeverRebound: bool = DEVICES.forall(d =>
    ghost.memoryLog.get(d).forall(a => ghost.memoryLog.get(d).forall(b =>
      (a._1 == b._1 and a._2 == b._2) implies a._3 == b._3)))

  // §7.4 twin check: a device never pins two generations of one vault with one counter.
  val inv_noTwinPinned: bool = DEVICES.forall(d =>
    ghost.seen.get(d).forall(a => ghost.seen.get(d).forall(b =>
      (a.vault == b.vault and a.counter == b.counter) implies a.gen == b.gen)))

  // §7.4 counter check: a device never accepts a generation older than one it accepted.
  val inv_noRollbackAccepted: bool = not(ghost.rolledBack)

  // §6: an accepted manifest always applies: nothing missing, nothing undecryptable.
  val inv_readsNeverBreak: bool = match ghost.lastEvent {
    | Refused(x) => not(Set(MissingObject, CorruptBundle, CannotDecryptBundle).contains(x.reason))
    | _ => true
  }

  // §8.4 / 8c: a device never binds one number to new content while an earlier binding
  // of it may have landed — the crash-lagged writer (lost acknowledgement).
  val inv_noNumberRebound: bool = ghost.allocs.forall(a => ghost.allocs.forall(b =>
    (a.dev == b.dev and a.vault == b.vault and a.seq == b.seq and a.digest != b.digest)
      implies (a.fate == NotLanded or b.fate == NotLanded)))

  // --- format version 3 (FORMAT.md §5, §9.3, §10) ---

  // A forgery is accepted only at the documented limit: by a device that held a
  // classic identity and whose pin did not record version 3. So a device pinned at
  // version 3, and a device with no classic identity, never accept one.
  val inv_forgeryOnlyAtTheLimit: bool =
    ghost.forgedAccepts.forall(x => x.classic and x.pinFormat != 3)

  // The damage that matters: no device ever writes a version-3 generation encrypted to
  // the forger's key (which would hand it everything written from then on).
  val inv_noGenuineV3ToAttacker: bool = host.gens.values().forall(g =>
    (not(g.forged) and g.format == 3) implies g.recipients.forall(k => k.holder != ATTACKER))

  // A generation the forger wrote, or one built on such a generation. A device that
  // accepted a forgery at the documented limit then writes what the forger declared,
  // unlisted types included: that is the limit's consequence, not a separate defect.
  def tainted(g: Gen): bool = g.forged or g.lineage.exists(x => gen(x).forged)

  // §5: a genuine generation's keys are of one kind, and its version is that kind's.
  val inv_versionMatchesKinds: bool = host.gens.values().forall(g => not(tainted(g)) implies {
    val kinds = g.recipients.map(k => k.kind)
    kinds.size() == 1 and kinds.forall(k => k != Other and g.format == versionOfKind(k))
  })

  // §7.4: along a device's accepted history of one vault, the version never goes down.
  val inv_noDowngradeAccepted: bool = DEVICES.forall(d =>
    ghost.seen.get(d).forall(a => ghost.seen.get(d).forall(b =>
      (a.vault == b.vault and a.counter < b.counter) implies gen(a.gen).format <= gen(b.gen).format)))

  // --- honest host only ---

  // §9.4: an acknowledged write is never erased: it stays in the branch's lineage.
  val inv_ackedDurable: bool = HONEST_HOST implies ghost.acked.subseteq(truth)

  // Every device's memory points at a generation that really was on the branch.
  val inv_viewOnTruth: bool = HONEST_HOST implies DEVICES.forall(d =>
    devices.get(d).pins.keys().forall(k => truth.contains(devices.get(d).pins.get(k).digest)))

  // The branch's history binds every sequence number to one ciphertext.
  val inv_lineConsistent: bool = HONEST_HOST implies truth.forall(a => truth.forall(b =>
    gen(a).bundles.keys().intersect(gen(b).bundles.keys()).forall(s =>
      gen(a).bundles.get(s).digest == gen(b).bundles.get(s).digest)))

  val safety: bool = and {
    inv_seqfloorCoversBundles, inv_rootedAtLowest, inv_prereqClosure, inv_refsClosed,
    inv_oneSetPerGeneration, inv_setChangesOnlyByCompaction,
    inv_repoConnected, inv_confirmedMeansApplied, inv_confirmedWithinSeqfloor, inv_memoryNeverRebound, inv_noTwinPinned,
    inv_noRollbackAccepted, inv_readsNeverBreak, inv_noNumberRebound,
    inv_ackedDurable, inv_viewOnTruth, inv_lineConsistent,
    inv_forgeryOnlyAtTheLimit, inv_noGenuineV3ToAttacker, inv_versionMatchesKinds, inv_noDowngradeAccepted,
  }
}

module protocol_honest {
  import protocol(
    DEVICES = Set("A", "B"), URLS = Set("ssh", "https"), REFS = Set("main", "dev"),
    MAX_COMMITS = 4, HONEST_HOST = true,
    INDET_AS_REJECT = false, COMPACT_BLIND_FORCE = false, PIN_PER_URL = false,
    SET_CHANGE_BY_PUSH = false, PUSH_RECORDS_BASE = false, PQ_MODE = "off"
  ).*
}

module protocol_malicious {
  import protocol(
    DEVICES = Set("A", "B"), URLS = Set("ssh", "https"), REFS = Set("main", "dev"),
    MAX_COMMITS = 4, HONEST_HOST = false,
    INDET_AS_REJECT = false, COMPACT_BLIND_FORCE = false, PIN_PER_URL = false,
    SET_CHANGE_BY_PUSH = false, PUSH_RECORDS_BASE = false, PQ_MODE = "off"
  ).*
}

module protocol_malicious3 {
  import protocol(
    DEVICES = Set("A", "B", "C"), URLS = Set("ssh", "https"), REFS = Set("main", "dev"),
    MAX_COMMITS = 5, HONEST_HOST = false,
    INDET_AS_REJECT = false, COMPACT_BLIND_FORCE = false, PIN_PER_URL = false,
    SET_CHANGE_BY_PUSH = false, PUSH_RECORDS_BASE = false, PQ_MODE = "off"
  ).*
}

// Format version 3: keygen, rekey, repair, key leaks and a forger, every rule in force.
module protocol_pq_honest {
  import protocol(
    DEVICES = Set("A", "B"), URLS = Set("ssh", "https"), REFS = Set("main", "dev"),
    MAX_COMMITS = 4, HONEST_HOST = true,
    INDET_AS_REJECT = false, COMPACT_BLIND_FORCE = false, PIN_PER_URL = false,
    SET_CHANGE_BY_PUSH = false, PUSH_RECORDS_BASE = false, PQ_MODE = "on"
  ).*
}

module protocol_pq {
  import protocol(
    DEVICES = Set("A", "B"), URLS = Set("ssh", "https"), REFS = Set("main", "dev"),
    MAX_COMMITS = 4, HONEST_HOST = false,
    INDET_AS_REJECT = false, COMPACT_BLIND_FORCE = false, PIN_PER_URL = false,
    SET_CHANGE_BY_PUSH = false, PUSH_RECORDS_BASE = false, PQ_MODE = "on"
  ).*
}
