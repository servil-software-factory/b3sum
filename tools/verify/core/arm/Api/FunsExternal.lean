module
public import Api.Calls
@[expose] public section
open Aeneas Aeneas.Std
namespace actual_api

abbrev maxDegree : Usize := 128#usize
abbrev twiceMaxDegree : Usize := 256#usize
theorem maxDegree_le : maxDegree.val ≤ 128 := by decide
theorem twiceMaxDegree_eq : twiceMaxDegree.val = 2 * maxDegree.val := by decide

def width : Arch → Usize
  | .NEON => 16#usize
  | .SME2 => 128#usize

def turn (p : Arch) : platform.Sme2Turn := ⟨p,false⟩
def selector (_ : Arch) : Option Arch := none

def tag : Arch → U8
  | .NEON => 6#u8
  | .SME2 => 7#u8

/-- Only the two repr(u8) tags 6 and 7 denote a Platform on Arm. -/
def core.intrinsics.transmute (_ : Type) (code : U8) : Result platform.Platform :=
  match code.val with
  | 6 => .ok .NEON
  | 7 => .ok .SME2
  | _ => .fail .undef

theorem tag_props (p : Arch) :
    UScalar.cast .U8 (read_discriminant p) = tag p ∧ tag p ≠ 0#u8 ∧
    core.intrinsics.transmute platform.Platform (tag p) = .ok p := by
  cases p <;> exact ⟨by rfl',by decide,by rfl'⟩

def core.ops.range.Range.contains {I T : Type _} (_ : core.cmp.PartialOrd I I)
    (lo : core.cmp.PartialOrd I T) (hi : core.cmp.PartialOrd T I)
    (r : core.ops.range.Range I) (x : T) : Result Bool := do
  let b ← lo.le r.start x
  if b then hi.lt x r.«end» else .ok false

variable [m : Machine]
def core.sync.atomic.AtomicBoolAlign1U8.new (v : Bool) : Result (Atomic Bool (Align1 U8)) := .ok ⟨v⟩
def core.sync.atomic.AtomicBoolAlign1U8.load := m.busy
def core.sync.atomic.AtomicBoolAlign1U8.store := m.markBusy
abbrev prefetch_cold := m.prefetch
abbrev hash_one_chunk_root := m.one none
abbrev tree.PlatformKernels.Insts.Blake3_servil_coreTreeKernels.subtree := m.subtree
abbrev tree.PlatformKernels.Insts.Blake3_servil_coreTreeKernels.children := m.children

end actual_api
