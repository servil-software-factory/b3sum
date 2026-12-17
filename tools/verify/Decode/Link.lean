import Decode.Complete
import Parse.Links

/-! Close the *input* decoder assumption at the real record cap. Keep the
    spelling and the decoded file name separate. The checker's downstream
    terminal display service, files and scheduler are not implemented here. -/
open Aeneas Aeneas.Std Result
namespace B3sumVerify.Escape
open Parse

local instance linked : parse_api.Decoder := ⟨decode_api.check.unescape⟩

/-- This field contains the name only (without a leading escape marker).
    In particular, a NUL or replacement character cannot be smuggled in
    using `x` or `u`. Escaped newlines are allowed inside the decoded name. -/
def Name (marked : Bool) (s : String) (r : Entry) : Prop :=
  printable s ∧ valid r.file_path ∧ r.file_path ≠ "" ∧
  if marked then Reads s r.file_path ∧ r.escaped_display = some ("\\" ++ s)
  else r.file_path = s ∧ r.escaped_display = none

def Record (line : String) (r : Entry) : Prop :=
  ∃ marked bsd s cr lf, Name marked s r ∧ line = wire marked bsd r.expected_hash s ++ ending cr lf

theorem spelled (flag : Bool) (s : String) (r : Entry) (fit : Fits s) :
    names flag s r ↔ Name flag s r := by
  cases flag
  · rfl
  · have exactName : parse_api.Decoder.decode s = ok (.Ok r.file_path) ↔ Reads s r.file_path :=
      success s r.file_path fit
    simp only [names,Name,exactName]

private theorem room {marked bsd s cr lf line h} (fit : Fits line)
    (eq : line = wire marked bsd h s ++ ending cr lf) : Fits s := by
  rw [eq] at fit
  cases bsd <;> simp only [wire,columns,↓reduceIte,Bool.false_eq_true,Fits,String.utf8ByteSize_append]
    at fit ⊢ <;> omega

theorem resolved (line : String) (r : Entry) (fit : Fits line) :
    Form line r ↔ Record line r := by
  constructor
  · rintro ⟨m,k,s,c,l,p,h⟩
    exact ⟨m,k,s,c,l,(spelled m s r (room fit h)).mp p,h⟩
  · rintro ⟨m,k,s,c,l,p,h⟩
    exact ⟨m,k,s,c,l,(spelled m s r (room fit h)).mpr p,h⟩

/-- Bidirectional wire grammar with *no* decoder as an input. -/
theorem entry (line : String) (r : Entry) (fit : Fits line) :
    @parse_api.check.parse_check_line linked line = ok (.Ok r) ↔ Record line r :=
  (grammar line r).trans (resolved line r fit)

/-- Display the original marked spelling rather than a newly decoded
    newline. This property concerns the return of `display_str`, not all
    subsequent I/O, or the visual appearance of arbitrary Unicode text. -/
theorem label (line : String) (r : Entry) (fit : Fits line)
    (ok' : @parse_api.check.parse_check_line linked line = ok (.Ok r)) :
    ∃ marked bsd s cr lf, ∃ sl : Std.Str, Name marked s r ∧
      line = wire marked bsd r.expected_hash s ++ ending cr lf ∧
      r.file_path.utf8ByteSize ≤ s.utf8ByteSize ∧ printable (Parse.lead marked ++ s) ∧
      b3sum_api.check.ParsedCheckLine.display_str (application r) = ok sl ∧
      sl.val.map byte = raw (Parse.lead marked ++ s) := by
  obtain ⟨m,k,s,c,l,view,p,h,rest⟩ := display line r fit ok'
  have field := (spelled m s r (room fit h)).mp p
  refine ⟨m,k,s,c,l,view,field,h,?_,rest⟩
  cases m
  · have eq : r.file_path = s ∧ r.escaped_display = none := field.2.2.2
    rw [eq.1]
  · have read : Reads s r.file_path ∧ r.escaped_display = some ("\\" ++ s) := field.2.2.2
    exact bounded read.1

private theorem frameCode {xs : List U8} (r : Entry) (cap : xs.length ≤ 1048576) :
    (∃ line : String, line.toUTF8 = manifest_api.encoded xs ∧ Form line r) ↔
    (∃ line : String, line.toUTF8 = manifest_api.encoded xs ∧ Record line r) := by
  apply exists_congr;intro line
  apply and_congr_right;intro bytes
  apply resolved
  have big := usize_max_ge;rw [UScalar.max_USize_eq] at big
  change line.toUTF8.size ≤ Usize.max
  rw [bytes,show (manifest_api.encoded xs).size = xs.length by simp [manifest_api.encoded,ByteArray.size]];omega

variable [manifest_api.Services] {R : Type} {buf : Line.Reader R} {unread : R → List U8}

theorem framed (law : Line.Faithful buf unread) (start next : R)
    (initial out : Line.Buffer) {value} (r : Entry)
    (read' : Line.standard buf start initial = ok (.Ok value,out,next)) :
    let xs := Line.frame (unread start)
    unread next = Line.suffix (unread start) ∧
    (@readAs linked value r ↔ xs.length ≤ 1048576 ∧ xs ≠ [] ∧
      ∃ line : String, line.toUTF8 = manifest_api.encoded xs ∧ Record line r) := by
  obtain ⟨rest,form⟩ := Parse.framed law start next initial out r read'
  exact ⟨rest,form.trans (and_congr_right fun cap => and_congr_right fun _ => frameCode r cap)⟩

variable [m : actual_api.Machine] [pool_api.Replies] [FileCalls]

/-- Close the decoder in the success predicate itself. Check the
    executable dependency graph from here independently of proof edges. -/
def Compared (d : Line.Reader R) (start next : R) (initial out : Line.Buffer)
    (r : Entry) (sl : Std.Str) (other : B3sumRuntime) (mode : Locked.Mode) (x : Slice U8)
    (a : b3sum_api.Args) (o last : Layout.Buf) : Prop :=
  Passed d start next initial out r sl other mode x a o last

/-- Success for an explicit serial quiet comparison includes the whole
    first frame and unescaped name. `x` is a supplied slice; no assertion
    is made about the object the OS will open for that name. -/
theorem quiet (law : Line.Faithful buf unread) (ready : Line.Ready buf) (start : R) (initial : Line.Buffer)
    (r : Entry) (sl : Std.Str) (other : B3sumRuntime) (lower : Serial.Lower m)
    (mode : Locked.Mode) (fits : Locked.Fits mode) (x : Slice U8) (choice : pool_api.use_pool_for x.len = ok false)
    (a : b3sum_api.Args) (q : a.command = .Check true) (o last : Layout.Buf) (rest : List U8) :
    (∃ next out, Compared buf start next initial out r sl other mode x a o last ∧ unread next = rest) ↔
    let xs := Line.frame (unread start)
    rest = Line.suffix (unread start) ∧ xs.length ≤ 1048576 ∧ xs ≠ [] ∧
    (∃ line : String, line.toUTF8 = manifest_api.encoded xs ∧ Record line r) ∧
    sl.val.map byte = raw (r.escaped_display.getD r.file_path) ∧
    r.expected_hash.val.map byte = c2spDigest mode x.val ∧
    (∃ z, other.escape_terminal_text sl false = ok z) ∧ last = o := by
  refine (Parse.quiet law ready start initial r sl other lower mode fits x choice a q o last rest).trans ?_
  exact and_congr_right fun _ => and_congr_right fun cap => and_congr_right fun _ =>
    and_congr_left fun _ => frameCode r cap

/-- Cold initialization through the unescaped first-frame quiet check on a short
    slice (0..=1,024 B per slice and raw context). Needs only `Single` and a
    pool-width read. -/
def ShortCompared (pid : I32) (before now : U8) (checks : Result (actual_api.Arch × Usize)) (seen : U16)
    (d : Line.Reader R) (start next : R) (initial out : Line.Buffer)
    (r : Entry) (sl : Std.Str) (other : B3sumRuntime) (mode : Locked.Mode) (x : Slice U8)
    (a : b3sum_api.Args) (o last : Layout.Buf) : Prop :=
  ShortPassed pid before now checks seen d start next initial out r sl other mode x a o last

theorem short_quiet (law : Line.Faithful buf unread) (ready : Line.Ready buf) (start : R)
    (initial : Line.Buffer) (r : Entry) (sl : Std.Str) (other : B3sumRuntime) (one : Serial.Single m)
    (pid : I32) (before now : U8) (p : actual_api.Arch) (count : Usize)
    (mode : Locked.Mode) (fits : Locked.ShortFits mode) (x : Slice U8) (le : x.val.length ≤ 1024)
    (w : Usize) (width : pool_api.Replies.width = ok w)
    (a : b3sum_api.Args) (q : a.command = .Check true) (o last : Layout.Buf) (rest : List U8) :
    (∃ next out, ShortCompared pid before now (ok (p, count)) (Launch.slot now (actual_api.tag p))
        buf start next initial out r sl other mode x a o last ∧ unread next = rest) ↔
    let xs := Line.frame (unread start)
    rest = Line.suffix (unread start) ∧ xs.length ≤ 1048576 ∧ xs ≠ [] ∧
    (∃ line : String, line.toUTF8 = manifest_api.encoded xs ∧ Record line r) ∧
    sl.val.map byte = raw (r.escaped_display.getD r.file_path) ∧
    r.expected_hash.val.map byte = c2spDigest mode x.val ∧
    (∃ z, other.escape_terminal_text sl false = ok z) ∧ last = o := by
  refine (Parse.short_quiet law ready start initial r sl other one pid before now p count
    mode fits x le w width a q o last rest).trans ?_
  exact and_congr_right fun _ => and_congr_right fun cap => and_congr_right fun _ =>
    and_congr_left fun _ => frameCode r cap
end B3sumVerify.Escape
