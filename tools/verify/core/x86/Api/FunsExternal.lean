module
public import Api.Calls
@[expose] public section
open Aeneas Aeneas.Std
namespace actual_api

abbrev maxDegree : Usize := 32#usize
abbrev twiceMaxDegree : Usize := 64#usize
theorem maxDegree_le : maxDegree.val ≤ 128 := by decide
theorem twiceMaxDegree_eq : twiceMaxDegree.val = 2 * maxDegree.val := by decide

def width : Arch → Usize
  | .SSE41 => 4#usize
  | .AVX2 => 8#usize
  | .AVX512 => 32#usize

def turn (p : Arch) : platform.Sme2Turn := ⟨p⟩
def selector (p : Arch) := some p

def tag : Arch → U8
  | .SSE41 => 3#u8
  | .AVX2 => 4#u8
  | .AVX512 => 5#u8

/-- Only the three repr(u8) tags 3, 4 and 5 denote a Platform on x86-64. -/
def core.intrinsics.transmute (_ : Type) (code : U8) : Result platform.Platform :=
  match code.val with
  | 3 => .ok .SSE41
  | 4 => .ok .AVX2
  | 5 => .ok .AVX512
  | _ => .fail .undef

theorem tag_props (p : Arch) :
    UScalar.cast .U8 (read_discriminant p) = tag p ∧ tag p ≠ 0#u8 ∧
    core.intrinsics.transmute platform.Platform (tag p) = .ok p := by
  cases p <;> exact ⟨by rfl',by decide,by rfl'⟩

-- The extracted Rust path repeats the module name. The actual subtree
-- and children methods are transparent on x86.
set_option linter.dupNamespace false in
abbrev chunk_root.chunk_root [m : Machine] (p : Arch) := m.one (some p)

end actual_api
