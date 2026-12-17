import Report
import FileResult

/-! The ordinary EOF branch needs neither a streaming worker, pool
    initialization nor a claim about the length in the file metadata.
    The bytes here are the buffer *returned* by the positioned read. -/
open Aeneas Aeneas.Std Result b3sum_api file_end
namespace B3sumVerify.Locked
variable [m : actual_api.Machine] [pool : pool_api.Replies] [files : FileCalls]

/-- Start with the actual `read_capped_with` reply. An observed EOF on
    this path leaves the file token unchanged and cursor_moved false. -/
theorem positioned (other : B3sumRuntime) (lower : Serial.Lower m) (mode : Mode) (fits : Fits mode)
    (f : Input.File) (buf returned : Input.Buffer)
    (read : files.capped f.fd .Positioned buf 4194304#usize = ok (.Ok true,returned))
    (w : Usize) (width : pool.width = ok w) (localOnly : returned.deref.val.length < 524288 ∨ w = 1#usize) :
    ∃ answer, @finish_positioned_hash (link other) files mode f buf = ok (.Ok answer,f,returned) ∧
      Input.Correct mode returned.deref.val false answer ∧ run other mode returned.deref = ok answer.hash := by
  let _ : B3sumRuntime := link other
  obtain ⟨d,found,value⟩ := no_pool other lower mode fits returned.deref w width localOnly
  refine ⟨⟨d,UScalar.cast .U64 returned.deref.len,false⟩,?_,⟨value,Input.size _,rfl⟩,found⟩
  apply Input.after_read _ _ _ _ true false (Input.positioned _ _ _ _ _ read)
  change hash_slice_32 mode returned.deref = ok d at found
  simp only [finish_capped,↓reduceIte,found,bind_ok,Std.lift]

/-- Every Boolean verdict on the positioned EOF route checks the entire
    returned input. The expected digest need not come from a trusted file. -/
theorem file_verdict (other : B3sumRuntime) (lower : Serial.Lower m) (mode : Mode) (fits : Fits mode)
    (f : Input.File) (buf returned : Input.Buffer)
    (read : files.capped f.fd .Positioned buf 4194304#usize = ok (.Ok true,returned))
    (w : Usize) (width : pool.width = ok w) (localOnly : returned.deref.val.length < 524288 ∨ w = 1#usize)
    (display : Str) (expected : Hash) (a : Args) (o last : output.OutBuf) (b : Bool)
    (h : @Input.report (link other) files mode f buf display expected a o = ok (.Ok b,last)) :
    b = true ↔ expected.val.map byte = c2spDigest mode returned.deref.val := by
  obtain ⟨r,done,_,found⟩ := positioned other lower mode fits f buf returned read w width localOnly
  have choice := Schedule.local_choice returned.deref.len w width localOnly
  apply verdict other lower mode fits returned.deref choice display expected a o last b
  simp only [Input.report,done,bind_tc_ok] at h
  simp only [checkRun,found,bind_tc_ok]; exact h

/-- Cold initialization through positioned EOF read (0..=1,024 B) and
    `emit_checked_result`. Needs only `Single` and a pool-width read. -/
theorem short_file_verdict (other : B3sumRuntime) (one : Serial.Single m)
    (pid : I32) (before now : U8) (p : actual_api.Arch) (count : Usize)
    (mode : Mode) (fits : ShortFits mode)
    (f : Input.File) (buf returned : Input.Buffer)
    (read : files.capped f.fd .Positioned buf 4194304#usize = ok (.Ok true, returned))
    (le : returned.deref.val.length ≤ 1024)
    (w : Usize) (width : pool.width = ok w)
    (display : Str) (expected : Hash) (a : Args) (o last : output.OutBuf) (b : Bool)
    (h : Launch.afterInit m pid before now (ok (p, count)) (Launch.slot now (actual_api.tag p))
      (fun m' => @Input.report (@link m' pool other) files mode f buf display expected a o) = ok (.Ok b, last)) :
    b = true ↔ expected.val.map byte = c2spDigest mode returned.deref.val := by
  let m' := {m with startup := Launch.warm (Launch.slot now (actual_api.tag p))}
  rw [Launch.afterInit_ok] at h
  obtain ⟨d, found, value⟩ := @short_run_ready m' pool other ⟨p, Launch.published m' now p rfl⟩ one mode fits returned.deref le w width
  have fin : @finish_positioned_hash (@link m' pool other) files mode f buf =
      ok (.Ok ⟨d, UScalar.cast .U64 returned.deref.len, false⟩, f, returned) := by
    let _ : B3sumRuntime := @link m' pool other
    apply Input.after_read _ _ _ _ true false (Input.positioned _ _ _ _ _ read)
    change hash_slice_32 mode returned.deref = ok d at found
    simp only [finish_capped, ↓reduceIte, found, bind_ok, Std.lift]
  simp only [Input.report, fin, bind_tc_ok] at h
  rw [@Locked.returned m' pool files other display expected (.Ok d) a o last b h,
    core.result.Result.Ok.injEq, ← value]
  constructor
  · rintro rfl; rfl
  · intro eq
    apply Std.Array.ext
    exact (List.map_injective_iff.mpr fun (x y : U8) hxy => by
      have := congrArg u8of hxy; simpa only [u8of_byte] using this) eq.symm
end B3sumVerify.Locked
