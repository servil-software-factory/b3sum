import Decode.Frame

/-! A length-aware handoff between producer and consumer. The `packet`
    used by the second statement is the *same object* as in the first.
    They do not need to use the same runtime, machine or file services.
    No file lookup is modeled. -/
open Aeneas Aeneas.Std Result
namespace B3sumVerify.Escape
open Parse
attribute [local instance] linked

def format (bsd : Bool) : b3sum_api.args.OutputFormat := .Text (if bsd then .Bsd else .Gnu)

private theorem layout (bsd : Bool) (s : String) (h : Digest) (v : Layout.Name)
    (flag : v.escaped = marker s) (bytes : v.text.val.map byte = raw (text s)) :
    Layout.record (format bsd) v (h.val.map byte) = raw (outputLine bsd s h) := by
  have hex : raw (hexText h) = encodeHex (h.val.map byte) := Parse.text h
  cases bsd <;> cases m : marker s <;>
    simp only [format,Layout.record,flag,m,bytes,outputLine,wire,Parse.lead,columns,append,hex,
      ↓reduceIte,Bool.false_eq_true,List.append_assoc] <;> rfl

private theorem same {bsd : Bool} {s : String} {h : Digest} (good : valid s) (ne : s ≠ "")
    (r : Entry) (cap : cost bsd s ≤ 1048576) :
    (∃ line : String, line.toUTF8 = manifest_api.encoded (packet bsd s h) ∧ Record line r) ↔
    r = original s h := by
  have fit : Fits (outputLine bsd s h) := by
    have big := usize_max_ge;rw [UScalar.max_USize_eq] at big
    rw [← countBytes bsd s h,packet,List.length_map,Escape.width] at cap
    unfold Fits;omega
  have yes : Record (outputLine bsd s h) (original s h) :=
    ⟨marker s,bsd,text s,false,true,recordName s h good ne,rfl⟩
  constructor
  · rintro ⟨line,eq,entry'⟩
    have equal : line = outputLine bsd s h := (Parse.same ..).mp
      (congrArg (fun a : ByteArray => a.data.toList) (eq.trans (source bsd s h).symm))
    subst line
    exact Parse.unambiguous ((resolved _ _ fit).mpr entry') ((resolved _ _ fit).mpr yes)
  · rintro rfl;exact ⟨_,source bsd s h,yes⟩

private theorem labelEq (s : String) (h : Digest) :
    (original s h).escaped_display.getD (original s h).file_path = shownText s := by
  cases m : marker s <;> simp [shownText,Parse.lead,original,m]
  exact (plainOutput m).1.symm

private theorem packetSize (bsd : Bool) (s : String) (h : Digest) :
    ((packet bsd s h).map byte).length = cost bsd s := by rw [List.length_map,countBytes]

variable [m : actual_api.Machine] [pool_api.Replies] [FileCalls]

/-- Under the canonical spelling and lower service contracts, the record
    the full-width serial output path submits for delivery. `Settles`
    includes partial writes, no return assumption, and the final flush. -/
theorem issue (other : B3sumRuntime) (lower : Serial.Lower m) (mode : Locked.Mode) (fits : Locked.Fits mode)
    (x : Slice U8) (choice : pool_api.use_pool_for x.len = ok false)
    (a : b3sum_api.Args) (bsd : Bool) (s : String) (v : Layout.Name)
    (cmd : a.command = .Hash 32#u64 0#u64 (format bsd)) (shown : @Layout.Visible other s v)
    (flag : v.escaped = marker s) (bytes : v.text.val.map byte = raw (text s))
    (o : Layout.Buf) (hp : o.poisoned = false) (cap : o.buf.val.length ≤ 32768)
    (size : 32768 + cost bsd s ≤ UScalar.max .Usize) :
    ∃ h, Locked.run other mode x = ok h ∧ h.val.map byte = c2spDigest mode x.val ∧
      b3sum_api.Args.is_standard_32 a = ok true ∧
      Delivery.Settles o ((packet bsd s h).map byte) (Locked.printRun other mode x s a o) := by
  obtain ⟨h,run,value⟩ := Locked.digest other lower mode fits x choice
  have record : Layout.record (format bsd) v ((c2spDigest mode x.val).take (32#u64).val) =
      (packet bsd s h).map byte := by
    rw [← value,List.take_of_length_le (by simp),packet,map_byte_u8of,layout bsd s h v flag bytes]
  have result := Locked.stdout other lower mode fits x choice a _ _ s v cmd (by decide)
    (fun _ => shown) o hp cap (by rwa [record,packetSize])
  rw [record] at result
  exact ⟨h,run,value,result⟩

section Consumer
variable [manifest_api.Services] {R : Type} {buf : Line.Reader R} {unread : R → List U8}

/-- Rechecking a lossless Unix name. No assumption that the emitted
    line fits the limit, or even that the comparison returned. A line
    that prints but exceeds the cap cannot yield a passing comparison.
    The serialized hash must match the digest of the entire new slice. -/
theorem recheck (law : Line.Faithful buf unread) (ready : Line.Ready buf) (start : R)
    (initial : Line.Buffer) (bsd : Bool) (s : String) (h : Digest) (good : valid s) (ne : s ≠ "")
    (tail : List U8) (stream : unread start = packet bsd s h ++ tail)
    (r : Entry) (sl : Std.Str) (other : B3sumRuntime) (lower : Serial.Lower m)
    (mode : Locked.Mode) (fits : Locked.Fits mode) (x : Slice U8) (choice : pool_api.use_pool_for x.len = ok false)
    (a : b3sum_api.Args) (q : a.command = .Check true) (o last : Layout.Buf) (rest : List U8) :
    (∃ next out, Compared buf start next initial out r sl other mode x a o last ∧ unread next = rest) ↔
      rest = tail ∧ cost bsd s ≤ 1048576 ∧ r = original s h ∧ sl.val.map byte = raw (shownText s) ∧
      h.val.map byte = c2spDigest mode x.val ∧
      (∃ z, other.escape_terminal_text sl false = ok z) ∧ last = o := by
  obtain ⟨frame,remaining⟩ := boundary bsd s h good tail
  have nonempty : packet bsd s h ≠ [] := by
    have count := countBytes bsd s h
    intro e;rw [e,List.length_nil,cost] at count;split at count <;> omega
  rw [quiet law ready start initial r sl other lower mode fits x choice a q o last rest]
  simp only [stream,frame,remaining,countBytes]
  constructor
  · rintro ⟨eq,cap,_,rec',label,match'⟩
    obtain rfl := (same good ne _ cap).mp rec'
    exact ⟨eq,cap,rfl,by rwa [labelEq] at label,match'⟩
  · rintro ⟨eq,cap,rfl,label,match'⟩
    exact ⟨eq,cap,nonempty,(same good ne _ cap).mpr rfl,by rw [labelEq];exact label,match'⟩
end Consumer

/-- One interchange statement. The recipient may use a different machine,
    worker pool, file services and chunking. If given the whole packet
    as the next input, a quiet pass is possible *exactly* within the byte
    budget and for equal C2SP digests. No assumption of a successful
    write, read, parse, hash or comparison. Delivery to the recipient is
    not inferred from a write call. Equal hashes need not mean equal data. -/
theorem transfer (sender : B3sumRuntime) (lower : Serial.Lower m) (mode : Locked.Mode) (fits : Locked.Fits mode)
    (x : Slice U8) (choice : pool_api.use_pool_for x.len = ok false)
    (a : b3sum_api.Args) (bsd : Bool) (s : String) (v : Layout.Name) (good : valid s) (ne : s ≠ "")
    (cmd : a.command = .Hash 32#u64 0#u64 (format bsd)) (shown : @Layout.Visible sender s v)
    (flag : v.escaped = marker s) (bytes : v.text.val.map byte = raw (text s))
    (o : Layout.Buf) (hp : o.poisoned = false) (cap : o.buf.val.length ≤ 32768)
    (size : 32768 + cost bsd s ≤ UScalar.max .Usize) :
    ∃ h, Locked.run sender mode x = ok h ∧ h.val.map byte = c2spDigest mode x.val ∧
      Delivery.Settles o ((packet bsd s h).map byte) (Locked.printRun sender mode x s a o) ∧
      ∀ [client : actual_api.Machine] [pool_api.Replies] [FileCalls] [manifest_api.Services]
        {S : Type} {d : Line.Reader S} {view : S → List U8},
      Line.Faithful d view → Line.Ready d → ∀ r initial tail, view r = packet bsd s h ++ tail →
      ∀ receiver : B3sumRuntime, Serial.Lower client →
      (∀ sl : Std.Str, sl.val.map byte = raw (shownText s) → ∃ z, receiver.escape_terminal_text sl false = ok z) →
      ∀ y : Slice U8, pool_api.use_pool_for y.len = ok false → ∀ q : b3sum_api.Args, q.command = .Check true →
      ∀ b, (∃ next out e sl last, Compared d r next initial out e sl receiver mode y q b last) ↔
        cost bsd s ≤ 1048576 ∧ c2spDigest mode x.val = c2spDigest mode y.val := by
  obtain ⟨h,hash,digest,_,sent⟩ := issue sender lower mode fits x choice a bsd s v cmd shown flag bytes o hp cap size
  refine ⟨h,hash,digest,sent,?_⟩
  intro client workers files services S d view law ready r initial tail stream receiver calls displays y serial q quiet' b
  have iff' := recheck law ready r initial bsd s h good ne tail stream
  constructor
  · rintro ⟨next,out,e,sl,last,passed⟩
    obtain ⟨_,room,_,_,equal,_⟩ := (iff' e sl receiver calls mode fits y serial q quiet' b last (view next)).mp
      ⟨next,out,passed,rfl⟩
    exact ⟨room,digest.symm.trans equal⟩
  · rintro ⟨room,equal⟩
    have small : ((raw (shownText s)).map u8of).length ≤ Usize.max := by
      rw [List.length_map,Escape.width]
      have big := usize_max_ge; rw [UScalar.max_USize_eq] at big
      unfold cost at room; omega
    let sl := Slice.from _ small
    have label : sl.val.map byte = raw (shownText s) := by rw [show sl.val = _ from Slice.from_val ..,map_byte_u8of]
    obtain ⟨next,out,ok',_⟩ := (iff' (original s h) sl receiver calls mode fits y serial q quiet' b b tail).mpr
      ⟨rfl,room,rfl,label,digest.trans equal,displays sl label,rfl⟩
    exact ⟨next,out,_,_,_,ok'⟩

/-- End-to-end short-input interchange (0..=1,024 B per slice and raw context):
    both producer and independent recipient start from cold `initialize()` and
    require only `Serial.Single` and a pool-width read (`Serial.Lower` is unused). -/
theorem short_transfer (sender : B3sumRuntime) (one : Serial.Single m)
    (pid : I32) (before now : U8) (p : actual_api.Arch) (count : Usize)
    (mode : Locked.Mode) (fits : Locked.ShortFits mode) (x : Slice U8) (le : x.val.length ≤ 1024)
    (w : Usize) (width : pool_api.Replies.width = ok w)
    (a : b3sum_api.Args) (bsd : Bool) (s : String) (v : Layout.Name) (good : valid s) (ne : s ≠ "")
    (cmd : a.command = .Hash 32#u64 0#u64 (format bsd)) (shown : @Layout.Visible sender s v)
    (flag : v.escaped = marker s) (bytes : v.text.val.map byte = raw (text s))
    (o : Layout.Buf) (hp : o.poisoned = false) (cap : o.buf.val.length ≤ 32768)
    (size : 32768 + cost bsd s ≤ UScalar.max .Usize) :
    ∃ h, Launch.afterInit m pid before now (ok (p, count)) (Launch.slot now (actual_api.tag p))
        (fun m' => @Locked.run m' _ sender mode x) = ok h ∧
      h.val.map byte = c2spDigest mode x.val ∧
      Delivery.Settles o ((packet bsd s h).map byte)
        (Locked.shortPrintRun sender pid before now (ok (p, count)) (Launch.slot now (actual_api.tag p))
          mode x s a o) ∧
      ∀ [client : actual_api.Machine] [workers : pool_api.Replies] [FileCalls] [manifest_api.Services]
        {S : Type} {d : Line.Reader S} {view : S → List U8},
      Line.Faithful d view → Line.Ready d → ∀ r initial tail, view r = packet bsd s h ++ tail →
      ∀ receiver : B3sumRuntime, Serial.Single client →
      ∀ (pid' : I32) (before' now' : U8) (p' : actual_api.Arch) (count' : Usize) (w' : Usize),
      workers.width = ok w' →
      (∀ sl : Std.Str, sl.val.map byte = raw (shownText s) → ∃ z, receiver.escape_terminal_text sl false = ok z) →
      ∀ y : Slice U8, y.val.length ≤ 1024 → ∀ q : b3sum_api.Args, q.command = .Check true →
      ∀ b, (∃ next out e sl last,
        ShortCompared pid' before' now' (ok (p', count')) (Launch.slot now' (actual_api.tag p'))
          d r next initial out e sl receiver mode y q b last) ↔
        cost bsd s ≤ 1048576 ∧ c2spDigest mode x.val = c2spDigest mode y.val := by
  let m' := {m with startup := Launch.warm (Launch.slot now (actual_api.tag p))}
  obtain ⟨h, hash, digest⟩ := @Locked.short_run_ready m' _ sender ⟨p, Launch.published m' now p rfl⟩
    one mode fits x le w width
  have record : Layout.record (format bsd) v ((c2spDigest mode x.val).take (32#u64).val) = (packet bsd s h).map byte := by
    rw [← digest, List.take_of_length_le (by simp), packet, map_byte_u8of, layout bsd s h v flag bytes]
  have sent := Locked.short_stdout sender one pid before now p count mode fits x le w width a _ _ s v
    cmd (by decide) (fun _ => shown) o hp cap (by rwa [record, packetSize])
  rw [record] at sent
  refine ⟨h, by rw [Launch.afterInit_ok]; exact hash, digest, sent.2, ?_⟩
  intro client workers files services S d view law ready r initial tail stream receiver one'
    pid' before' now' p' count' w' width' displays y le' q quiet' b
  obtain ⟨frame, remaining⟩ := boundary bsd s h good tail
  have nonempty : packet bsd s h ≠ [] := by
    have c := countBytes bsd s h
    intro e; rw [e, List.length_nil, cost] at c; split at c <;> omega
  constructor
  · rintro ⟨next, out, e, sl, last, passed⟩
    have hq := (short_quiet law ready r initial e sl receiver one' pid' before' now' p' count'
      mode fits y le' w' width' q quiet' b last (view next)).mp ⟨next, out, passed, rfl⟩
    simp only [stream, frame, remaining, countBytes] at hq
    obtain ⟨_, room, _, rec', _, equal, _⟩ := hq
    obtain rfl := (same good ne _ room).mp rec'
    exact ⟨room, digest.symm.trans equal⟩
  · rintro ⟨room, equal⟩
    have small : ((raw (shownText s)).map u8of).length ≤ Usize.max := by
      rw [List.length_map, Escape.width]
      have big := usize_max_ge; rw [UScalar.max_USize_eq] at big
      unfold cost at room; omega
    let sl := Slice.from _ small
    have label : sl.val.map byte = raw (shownText s) := by rw [show sl.val = _ from Slice.from_val .., map_byte_u8of]
    have hq := (short_quiet law ready r initial (original s h) sl receiver one' pid' before' now' p' count'
      mode fits y le' w' width' q quiet' b b tail).mpr
    simp only [stream, frame, remaining, countBytes] at hq
    obtain ⟨next, out, ok', _⟩ := hq ⟨trivial, room, nonempty, (same good ne _ room).mpr rfl,
      by rw [labelEq]; exact label, digest.trans equal, displays sl label, trivial⟩
    exact ⟨next, out, _, _, _, ok'⟩
end B3sumVerify.Escape
