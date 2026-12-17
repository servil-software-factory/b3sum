import Parse.Grammar
import Manifest.Progress
import Check
import Report

/-! Join the values actually passed to the next operation. This does
    not model the batching driver, display service, path lookup or `main`. -/
open Aeneas Aeneas.Std Result parse_api
namespace B3sumVerify.Parse

/-- Feed only the exact UTF-8 view supplied by the reader into the
    parser. There is no path or digest reconstruction service. -/
def readAs [Decoder] (value : Option (core.result.Result Std.Str manifest_api.err.Error))
    (r : Entry) : Prop :=
  ∃ raw line, value = some (.Ok raw) ∧ String.toUTF8 line = manifest_api.encoded raw.val ∧
    check.parse_check_line line = ok (.Ok r)

private theorem asText {xs : List U8} (cap : xs.length ≤ 1048576) {line : String}
    (bytes : line.toUTF8 = manifest_api.encoded xs) :
    ∃ raw : Std.Str, raw.val = xs ∧ (manifest_api.encoded xs).IsValidUTF8 := by
  have fits : xs.length ≤ Usize.max := by
    have big := usize_max_ge; rw [UScalar.max_USize_eq] at big; omega
  exact ⟨Slice.from _ fits,Slice.from_val ..,bytes ▸ line.isValidUTF8⟩

/-- The first frame, *including* any terminating LF, determines whether
    this entry can be returned. The next record does not participate. -/
theorem framed [Decoder] [manifest_api.Services] {R : Type} {buf : Line.Reader R}
    {unread : R → List U8} (law : Line.Faithful buf unread) (start next : R)
    (initial out : Line.Buffer) {value} (r : Entry)
    (read : Line.standard buf start initial = ok (.Ok value,out,next)) :
    let xs := Line.frame (unread start)
    unread next = Line.suffix (unread start) ∧
    (readAs value r ↔ xs.length ≤ 1048576 ∧ xs ≠ [] ∧
      ∃ line : String, line.toUTF8 = manifest_api.encoded xs ∧ Form line r) := by
  obtain ⟨suffix,_,_,_,_,_,input⟩ := Line.at_limit law start next initial out read
  refine ⟨suffix,?_⟩
  constructor
  · rintro ⟨raw,line,got,bytes,parse⟩
    obtain ⟨limit,nonempty,_,all⟩ := (input raw).mp got
    rw [all] at bytes
    exact ⟨limit,nonempty,line,bytes,(grammar _ _).mp parse⟩
  · rintro ⟨limit,nonempty,line,bytes,parsed⟩
    obtain ⟨raw,eq,valid⟩ := asText limit bytes
    exact ⟨raw,line,(input raw).mpr ⟨limit,nonempty,valid,eq⟩,by rw [eq]; exact bytes,
      (grammar _ _).mpr parsed⟩

/-- Standard full-width named text only. The supplied path text must be
    printable and lossless; a marked name needs the indicated decoding
    reply. The hypothesis is about the *displayed* name, not the OS path. -/
theorem roundtrip [Decoder] (bsd : Bool) (v : Layout.Name) (s : String) (r : Entry)
    (visible : s.toUTF8.data.toList = v.text.val.map byte) (path : names v.escaped s r) :
    ∃ line : String, line.toUTF8.data.toList = Layout.record
        (.Text (if bsd then .Bsd else .Gnu)) v (r.expected_hash.val.map byte) ∧
      check.parse_check_line line = ok (.Ok r) := by
  refine ⟨wire v.escaped bsd r.expected_hash s ++ "\n",?_,(grammar _ _).mpr ?_⟩
  · have digest := text r.expected_hash
    rw [String.toUTF8_eq_toByteArray] at visible digest
    cases bsd <;> cases mark : v.escaped <;>
      simp only [wire,columns,lead,mark,Layout.record,Layout.ascii,↓reduceIte,
        Bool.false_eq_true,String.toUTF8_eq_toByteArray,String.toByteArray_append,
        ByteArray.toList_data_append,visible,digest,List.nil_append,List.append_assoc] <;> rfl
  · exact ⟨v.escaped,bsd,s,false,true,path,rfl⟩

/-- Plain printable names need no assumptions at all about `unescape`. -/
theorem plain [Decoder] (bsd cr lf : Bool) (s : String) (h : Digest)
    (safe : printable s) (nonempty : s ≠ "") :
    check.parse_check_line (wire false bsd h s ++ ending cr lf) = ok (.Ok ⟨none,s,h⟩) :=
  (grammar _ _).mpr ⟨false,bsd,s,cr,lf,⟨safe,safe.1,nonempty,And.intro rfl rfl⟩,rfl⟩

theorem unambiguous [Decoder] {line : String} {a b : Entry} (left : Form line a) (right : Form line b) :
    a = b := by
  have eq := ((grammar _ _).mpr left).symm.trans ((grammar _ _).mpr right)
  simpa using eq

/-- Identify the three fields of the same Rust structure between the
    parser and application captures. No re-decoding or path display. -/
def application (r : Entry) : b3sum_api.check.ParsedCheckLine :=
  { escaped_display := r.escaped_display, file_path := r.file_path, expected_hash := r.expected_hash }

private theorem with_marker (s : String) (flag : Bool) (clean : printable s) :
    printable (lead flag ++ s) := by
  cases flag
  · simpa [lead] using clean
  · obtain ⟨⟨nul,bad⟩,all⟩ := clean
    simp only [printable,valid,lead,↓reduceIte,String.toList_append,
      show "\\".toList = ['\\'] by rfl,List.cons_append,List.nil_append,List.mem_cons,
      not_or]
    refine ⟨⟨⟨by decide,nul⟩,⟨by decide,bad⟩⟩,?_⟩
    rintro c (rfl | h)
    · rfl
    · exact all c h

/-- `ParsedCheckLine::display_str` returns the original name field with
    its escape marker, not the possibly control-bearing decoded path.
    This is not a statement about the subsequent output service. -/
theorem display [Decoder] (line : String) (r : Entry) (fits : line.toUTF8.size ≤ Usize.max)
    (parsed : check.parse_check_line line = ok (.Ok r)) :
    ∃ marked bsd s cr lf, ∃ sl : Std.Str, names marked s r ∧
      line = wire marked bsd r.expected_hash s ++ ending cr lf ∧ printable (lead marked ++ s) ∧
      b3sum_api.check.ParsedCheckLine.display_str (application r) = ok sl ∧
      sl.val.map byte = (lead marked ++ s).toUTF8.data.toList := by
  obtain ⟨marked,bsd,s,cr,lf,valid,eq⟩ := (grammar _ _).mp parsed
  have fit : (lead marked ++ s).toUTF8.size ≤ Usize.max := by
    rw [eq] at fits
    cases bsd <;> simp only [wire,columns,↓reduceIte,Bool.false_eq_true,String.toUTF8_eq_toByteArray,
      String.toByteArray_append,ByteArray.size_append] at fits ⊢ <;> omega
  suffices ∃ sl : Std.Str, b3sum_api.check.ParsedCheckLine.display_str (application r) = ok sl ∧
      sl.val = (lead marked ++ s).toUTF8.data.toList.map u8of by
    obtain ⟨sl,run,bytes⟩ := this
    exact ⟨marked,bsd,s,cr,lf,sl,valid,eq,with_marker _ _ valid.1,run,by rw [bytes,map_byte_u8of]⟩
  cases marked
  · obtain ⟨same,none⟩ : r.file_path = s ∧ r.escaped_display = Option.none := valid.2.2.2
    simp only [lead,Bool.false_eq_true,↓reduceIte,String.empty_append,← same] at fit ⊢
    exact parsed_check_line_display_plain (application r) none fit
  · exact parsed_check_line_display_escaped (application r) _ (show
      Decoder.decode s = ok (.Ok r.file_path) ∧ r.escaped_display = some ("\\" ++ s) from valid.2.2.2).2 fit

private theorem shown [Decoder] (line : String) (r : Entry) (sl : Std.Str)
    (fits : line.toUTF8.size ≤ Usize.max) (parsed : check.parse_check_line line = ok (.Ok r)) :
    b3sum_api.check.ParsedCheckLine.display_str (application r) = ok sl ↔
    sl.val.map byte = (r.escaped_display.getD r.file_path).toUTF8.data.toList := by
  obtain ⟨flag,_,s,_,_,view,fields,_,_,call,h⟩ := display line r fits parsed
  have label : r.escaped_display.getD r.file_path = lead flag ++ s := by
    cases flag
    · obtain ⟨same,none⟩ : r.file_path = s ∧ r.escaped_display = Option.none := fields.2.2.2
      simp [lead,none,same]
    · have marked : r.escaped_display = some ("\\" ++ s) := (show Decoder.decode s = ok (.Ok r.file_path) ∧
          r.escaped_display = some ("\\" ++ s) from fields.2.2.2).2
      rw [marked]; rfl
  rw [call,label,← h,ok.injEq]
  constructor
  · rintro rfl; rfl
  · intro eq
    apply Slice.ext
    exact (List.map_injective_iff.mpr fun (x y : U8) hxy => by
      have := congrArg u8of hxy; simpa only [u8of_byte] using this) eq.symm

variable [d : Decoder] [m : actual_api.Machine] [pool_api.Replies] [files : FileCalls]

/-- Pass the *parsed* expected digest into the real comparison. Any
    reported success implies all 32 bytes, even on arbitrary hash replies. -/
theorem returned (line : String) (r : Entry) (parsed : check.parse_check_line line = ok (.Ok r))
    (other : B3sumRuntime) (display : Std.Str) (res : core.result.Result Digest b3sum_api.err.Error)
    (a : b3sum_api.Args) (o last : Layout.Buf) (b : Bool)
    (reported : @b3sum_api.check.emit_checked_result (Locked.link other) files display r.expected_hash res a o =
      ok (.Ok b,last)) :
    b = true ↔ ∃ e, Form line e ∧ res = .Ok e.expected_hash := by
  have form := (grammar _ _).mp parsed
  rw [Locked.returned _ _ _ _ _ _ _ _ reported]
  constructor
  · exact fun h => ⟨r,form,h⟩
  · rintro ⟨e,v,match'⟩; rwa [unambiguous form v]

/-- A serial verdict compares the canonical field in this line to the
    entire supplied slice. Retains the locked lower and scheduling laws. -/
theorem verdict (line : String) (r : Entry) (parsed : check.parse_check_line line = ok (.Ok r))
    (other : B3sumRuntime) (lower : Serial.Lower m) (mode : Locked.Mode) (fits : Locked.Fits mode)
    (x : Slice U8) (choice : pool_api.use_pool_for x.len = ok false)
    (display : Std.Str) (a : b3sum_api.Args) (o last : Layout.Buf) (b : Bool)
    (reported : Locked.checkRun other mode x display r.expected_hash a o = ok (.Ok b,last)) :
    b = true ↔ ∃ e, Form line e ∧ e.expected_hash.val.map byte = c2spDigest mode x.val := by
  have form := (grammar _ _).mp parsed
  rw [Locked.verdict other lower mode fits x choice _ _ _ _ _ _ reported]
  constructor
  · exact fun h => ⟨r,form,h⟩
  · rintro ⟨e,v,match'⟩; rwa [unambiguous form v]

variable [manifest_api.Services] {R : Type}

/-- Success of one explicit composition. The supplied data slice is the
    one to be hashed. This does not choose or open a path. -/
def Passed (buf : Line.Reader R) (start next : R) (initial out : Line.Buffer)
    (r : Entry) (sl : Std.Str) (other : B3sumRuntime) (mode : Locked.Mode) (x : Slice U8)
    (a : b3sum_api.Args) (o last : Layout.Buf) : Prop :=
  ∃ value, Line.standard buf start initial = ok (.Ok value,out,next) ∧ readAs value r ∧
    b3sum_api.check.ParsedCheckLine.display_str (application r) = ok sl ∧
    Locked.checkRun other mode x sl r.expected_hash a o = ok (.Ok true,last)

/-- No successful read, parse, hash or report as a premise. Given a
    progressing faithful reader and the serial contracts, characterize
    the whole quiet success, including any remaining records. The actual
    reporter still calls the escape service even for quiet success. -/
theorem quiet {buf : Line.Reader R} {unread : R → List U8}
    (law : Line.Faithful buf unread) (ready : Line.Ready buf) (start : R) (initial : Line.Buffer)
    (r : Entry) (sl : Std.Str) (other : B3sumRuntime) (lower : Serial.Lower m)
    (mode : Locked.Mode) (fits : Locked.Fits mode) (x : Slice U8) (choice : pool_api.use_pool_for x.len = ok false)
    (a : b3sum_api.Args) (q : a.command = .Check true) (o last : Layout.Buf) (rest : List U8) :
    (∃ next out, Passed buf start next initial out r sl other mode x a o last ∧ unread next = rest) ↔
    let xs := Line.frame (unread start)
    rest = Line.suffix (unread start) ∧ xs.length ≤ 1048576 ∧ xs ≠ [] ∧
    (∃ line : String, line.toUTF8 = manifest_api.encoded xs ∧ Form line r) ∧
    sl.val.map byte = (r.escaped_display.getD r.file_path).toUTF8.data.toList ∧
    r.expected_hash.val.map byte = c2spDigest mode x.val ∧
    (∃ z, other.escape_terminal_text sl false = ok z) ∧ last = o := by
  have report := Locked.quiet other lower mode fits x choice sl r.expected_hash a q o last
  have size (line : String) (xs : List U8) (eq : line.toUTF8 = manifest_api.encoded xs) :
      line.toUTF8.size = xs.length := by rw [eq]; simp [manifest_api.encoded,ByteArray.size]
  constructor
  · rintro ⟨next,out,⟨value,read,parse,view,accept⟩,rfl⟩
    obtain ⟨suffix,entry⟩ := framed law start next initial out r read
    obtain ⟨cap,ne,text⟩ := entry.mp parse
    obtain ⟨raw,line,_,eq,call⟩ := parse
    have room : line.toUTF8.size ≤ Usize.max := by rw [size line _ eq]; exact raw.property
    exact ⟨suffix,cap,ne,text,(shown line r sl room call).mp view,report.mp accept⟩
  · rintro ⟨rfl,cap,ne,⟨line,bytes,form⟩,view,hash⟩
    obtain ⟨raw,eq,valid⟩ := asText cap bytes
    obtain ⟨out,next,read,suffix,_⟩ := Line.returns law ready start initial 1048576#usize
    rw [(Line.accepted raw _ _).mpr ⟨cap,ne,valid,eq⟩] at read
    have call := (grammar _ _).mpr form
    refine ⟨next,out,⟨_,?_,⟨raw,line,rfl,by rw [eq]; exact bytes,call⟩,?_,report.mpr hash⟩,suffix⟩
    · simp only [Line.standard,Line.limit,Std.bind_tc_eq,bind_ok]; exact read
    · exact (shown line r sl (by rw [size line _ bytes,← eq]; exact raw.property) call).mpr view

/-- Cold initialization, bounded checkfile read, parse, short serial hash
    (0..=1,024 B per slice and raw context) and quiet verdict. Needs only
    `Single` and a pool-width read alongside the reader laws and display
    escape reply; no `Serial.Lower`, `Ready`, `take`, prefetch or batch law. -/
def ShortPassed (pid : I32) (before now : U8) (checks : Result (actual_api.Arch × Usize)) (seen : U16)
    (buf : Line.Reader R) (start next : R) (initial out : Line.Buffer)
    (r : Entry) (sl : Std.Str) (other : B3sumRuntime) (mode : Locked.Mode) (x : Slice U8)
    (a : b3sum_api.Args) (o last : Layout.Buf) : Prop :=
  ∃ value, Line.standard buf start initial = ok (.Ok value, out, next) ∧ readAs value r ∧
    b3sum_api.check.ParsedCheckLine.display_str (application r) = ok sl ∧
    Locked.shortCheckRun other pid before now checks seen mode x sl r.expected_hash a o = ok (.Ok true, last)

theorem short_quiet {buf : Line.Reader R} {unread : R → List U8}
    (law : Line.Faithful buf unread) (ready : Line.Ready buf) (start : R) (initial : Line.Buffer)
    (r : Entry) (sl : Std.Str) (other : B3sumRuntime) (one : Serial.Single m)
    (pid : I32) (before now : U8) (p : actual_api.Arch) (count : Usize)
    (mode : Locked.Mode) (fits : Locked.ShortFits mode) (x : Slice U8) (le : x.val.length ≤ 1024)
    (w : Usize) (width : pool_api.Replies.width = ok w)
    (a : b3sum_api.Args) (q : a.command = .Check true) (o last : Layout.Buf) (rest : List U8) :
    (∃ next out, ShortPassed pid before now (ok (p, count)) (Launch.slot now (actual_api.tag p))
        buf start next initial out r sl other mode x a o last ∧ unread next = rest) ↔
    let xs := Line.frame (unread start)
    rest = Line.suffix (unread start) ∧ xs.length ≤ 1048576 ∧ xs ≠ [] ∧
    (∃ line : String, line.toUTF8 = manifest_api.encoded xs ∧ Form line r) ∧
    sl.val.map byte = (r.escaped_display.getD r.file_path).toUTF8.data.toList ∧
    r.expected_hash.val.map byte = c2spDigest mode x.val ∧
    (∃ z, other.escape_terminal_text sl false = ok z) ∧ last = o := by
  have report := Locked.short_quiet other one pid before now p count mode fits x le w width sl r.expected_hash a q o last
  have size (line : String) (xs : List U8) (eq : line.toUTF8 = manifest_api.encoded xs) :
      line.toUTF8.size = xs.length := by rw [eq]; simp [manifest_api.encoded, ByteArray.size]
  constructor
  · rintro ⟨next, out, ⟨value, read, parse, view, accept⟩, rfl⟩
    obtain ⟨suffix, entry⟩ := framed law start next initial out r read
    obtain ⟨cap, ne, text⟩ := entry.mp parse
    obtain ⟨raw, line, _, eq, call⟩ := parse
    have room : line.toUTF8.size ≤ Usize.max := by rw [size line _ eq]; exact raw.property
    exact ⟨suffix, cap, ne, text, (shown line r sl room call).mp view, report.mp accept⟩
  · rintro ⟨rfl, cap, ne, ⟨line, bytes, form⟩, view, hash⟩
    obtain ⟨raw, eq, valid⟩ := asText cap bytes
    obtain ⟨out, next, read, suffix, _⟩ := Line.returns law ready start initial 1048576#usize
    rw [(Line.accepted raw _ _).mpr ⟨cap, ne, valid, eq⟩] at read
    have call := (grammar _ _).mpr form
    refine ⟨next, out, ⟨_, ?_, ⟨raw, line, rfl, by rw [eq]; exact bytes, call⟩, ?_, report.mpr hash⟩, suffix⟩
    · simp only [Line.standard, Line.limit, Std.bind_tc_eq, bind_ok]; exact read
    · exact (shown line r sl (by rw [size line _ bytes, ← eq]; exact raw.property) call).mpr view
end B3sumVerify.Parse
