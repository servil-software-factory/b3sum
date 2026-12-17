import Bytes
import Checked

/-! The low byte of DETECTED is either empty or a published repr(u8)
    platform tag ({3,4,5} on x86-64, {6,7} on Arm64). The high byte is
    independent of that choice. Only valid tags are modeled in `transmute`.
    No inter-thread visibility claim. -/
open Aeneas Aeneas.Std Result actual_api Checked OneBlock
namespace Launch

def word {t : UScalarTy} (n : Nat) : UScalar t := ⟨BitVec.ofNat t.numBits n⟩

theorem wval {t : UScalarTy} {n : Nat} (h : n < 2^t.numBits) : (@word t n).val = n := by
  change (BitVec.ofNat t.numBits n).toNat = n
  rw [BitVec.toNat_ofNat]; exact Nat.mod_eq_of_lt h

def slot (hi lo : U8) : U16 := word (256 * hi.val + lo.val)

private theorem number (hi lo : U8) : (slot hi lo).val = 256 * hi.val + lo.val := by
  have a : hi.val < 256 := hi.hBounds
  have b : lo.val < 256 := lo.hBounds
  exact wval (show 256 * hi.val + lo.val < 65536 by omega)

theorem tags (p : Arch) :
    UScalar.cast .U8 (read_discriminant p) = tag p ∧ tag p ≠ 0#u8 ∧
    core.intrinsics.transmute platform.Platform (tag p) = ok p := tag_props p

theorem low_byte (hi lo : U8) : low_byte_u16 (slot hi lo) = ok lo := by
  have hbytes : (slot hi lo).bv.toLEBytes =
      [(slot hi lo).bv.extractLsb' 0 8, ((slot hi lo).bv >>> 8).extractLsb' 0 8] := by
    rw [BitVec.toLEBytes.eq_1, ite_eq_left (by decide), BitVec.toLEBytes.eq_1, ite_eq_left (by decide),
      BitVec.toLEBytes.eq_1, ite_eq_right (by decide)]
    rfl
  have h0 : ((slot hi lo).bv.extractLsb' 0 8).toNat = lo.val := by
    rw [BitVec.extractLsb'_toNat, Nat.shiftRight_zero]
    change (slot hi lo).val % 256 = lo.val
    rw [number, Nat.mul_add_mod_self_left]
    exact Nat.mod_eq_of_lt lo.hBounds
  have hlo : (⟨(slot hi lo).bv.extractLsb' 0 8⟩ : U8) = lo := UScalar.eq_of_val_eq h0
  simp only [low_byte_u16, Std.lift, core.num.U16.to_le_bytes, hbytes, List.map_cons, List.map_nil,
    Array.index_usize, bind_ok]
  change ok (⟨(slot hi lo).bv.extractLsb' 0 8⟩ : U8) = ok lo
  rw [hlo]

private theorem high (hi lo : U8) : (slot hi lo &&& 65280#u16).val = 256 * hi.val := by
  rw [UScalar.val_and, number, lit]
  have a : hi.val < 256 := hi.hBounds
  have b : lo.val < 256 := lo.hBounds
  let n := 256 * hi.val + lo.val
  have upper : (n &&& 65280) / 2^8 = hi.val := by
    rw [Nat.and_div_two_pow]
    change (n / 256 &&& (2^8 - 1)) = hi.val
    rw [Nat.and_two_pow_sub_one_eq_mod]; unfold n; omega
  have lower : (n &&& 65280) % 2^8 = 0 := by rw [Nat.and_mod_two_pow]; exact Nat.and_zero _
  change n &&& 65280 = 256 * hi.val
  omega

/-- Replacing the low byte preserves all eight other bits, even on retry. -/
theorem replace (hi old new : U8) :
    platform.with_platform (slot hi old) new = ok (slot hi new) := by
  let x := slot hi old &&& 65280#u16
  let y := UScalar.cast .U16 new
  have a : x.val = 256 * hi.val := high hi old
  have b : y.val = new.val := by
    unfold y; rw [UScalar.cast_val_eq]
    have : new.val < 256 := new.hBounds
    exact Nat.mod_eq_of_lt (show new.val < 65536 by omega)
  have v : x.val + y.val = (slot hi new).val := by rw [a, b, number]
  have fit : x.val + y.val ≤ UScalar.max .U16 := by
    rw [v, UScalar.max]; have := (slot hi new).hBounds; omega
  obtain ⟨z, run, hz⟩ := succeeds (UScalar.add_spec (x := x) (y := y) fit)
  have sum : x + y = ok (slot hi new) := run.trans (congrArg ok (UScalar.eq_of_val_eq (hz.trans v)))
  have wrap : U16.wrapping_add x y = slot hi new := by
    apply UScalar.eq_of_val_eq
    rw [U16.wrapping_add_val_eq, v, UScalar.size, Nat.mod_eq_of_lt (slot hi new).hBounds]
  have both := And.intro sum wrap
  unfold x y at both
  simp only [platform.with_platform, Std.lift, bind_ok, both]

theorem initial : platform.DETECTED = ok ⟨0#u16⟩ ∧ self_test.INIT_STATE = ok ⟨0#u64⟩ := by
  rw [platform.DETECTED, self_test.INIT_STATE]; exact ⟨rfl, rfl⟩

theorem inspected (m : Machine) (hi lo : U8)
    (read : m.startup.read ⟨0#u16⟩ .Acquire = ok (slot hi lo)) :
    @platform.is_initialized m = ok (lo != 0#u8) := by
  simp only [platform.is_initialized, initial, core.sync.atomic.AtomicU16Align2U16.load,
    bind_ok, read, platform.is_initialized_word, low_byte]

theorem published (m : Machine) (hi : U8) (p : Arch)
    (read : m.startup.read ⟨0#u16⟩ .Relaxed = ok (slot hi (tag p))) :
    @platform.Platform.detect m = ok p := by
  simp only [platform.Platform.detect, initial, core.sync.atomic.AtomicU16Align2U16.load,
    bind_ok, read, low_byte, (tags p).2.1, ↓reduceIte, (tags p).2.2]

theorem premature (m : Machine) (hi : U8)
    (read : m.startup.read ⟨0#u16⟩ .Relaxed = ok (slot hi 0#u8)) :
    @platform.Platform.detect m = fail .panic := by
  simp only [platform.Platform.detect, initial, core.sync.atomic.AtomicU16Align2U16.load,
    bind_ok, read, low_byte, ↓reduceIte, platform.not_initialized, bind_fail]

/-- Subsequent reads see the given word. Even the initialization service
    calls would fail on this path. -/
abbrev warm (v : U16) : Startup where
  read _ _ := ok v
  pid := fail .panic
  enter _ _ _ _ _ := fail .panic
  finish _ _ _ := fail .panic
  record _ _ _ _ _ := fail .panic
  checks := fail .panic
  wait _ := fail .panic

def Ready (m : Machine) : Prop := ∃ p, @platform.Platform.detect m = ok p

end Launch
