import Service

/-! x86-64: only chunks and parents are batch services. No assumption
    about optional subtrees, child shortcuts or a prefetch service. -/
open Aeneas Aeneas.Std Result actual_api Walk Checked
namespace Serial
open tree.PlatformKernels.Insts

theorem degree (k : K) :
    Blake3_servil_coreTreeKernels.degree k = ok (width k.platform) ∧ Degree (width k.platform).val := by
  unfold Blake3_servil_coreTreeKernels.degree platform.Platform.simd_degree
  cases k.platform
  · exact ⟨rfl,by decide,by decide,2,rfl⟩
  · exact ⟨rfl,by decide,by decide,3,rfl⟩
  · exact ⟨rfl,by decide,by decide,5,rfl⟩

def Many (m : Machine) : Prop := ∀ k, Pairs (kernels m) k (width k.platform) (domain k)

theorem declined (k : K) (x : Input) (ahead : Usize) (t : U64) (out : Row) :
    Blake3_servil_coreTreeKernels.subtree k x ahead t out = ok (none,out) ∧
    Blake3_servil_coreTreeKernels.children k x ahead t = ok none := ⟨rfl,rfl⟩

theorem batches {m : Machine} (service : Many m) (k : K) (stop : Nat) :
    Batches (kernels m) k (width k.platform) (domain k) stop := by
  refine ⟨service k,?_,?_⟩
  · intro x ahead t out _ _ _ _ _ _
    exact .inl ⟨out,(declined k x ahead t out).1,rfl⟩
  · intro x ahead t _ _ _ _ _
    exact .inl (declined k x ahead t (zeroes 0#usize).to_slice).2

theorem manyReference (p : Arch) : Many (reference p) := by
  intro k
  have h := realized (domain k) _ 0 (degree k).2
  exact ⟨h.chunks,h.parents⟩

def Prefetch (_ : Machine) : Prop := True
theorem prefetchReference (p : Arch) : Prefetch (reference p) := trivial

/-- Successful acquisition can select a *different* platform. -/
def Acquires (m : Machine) : Prop := Launch.Ready m ∧
  ∀ p big, ∃ token, platform.Sme2Turn.take p big = ok token

theorem local_turn [Machine] (p : Arch) : platform.Sme2Turn.take p false = ok (turn p) := rfl

theorem takeReference (_ q : Arch) (big : Bool) :
    ∃ token, platform.Sme2Turn.take q big = ok token := ⟨turn q, rfl⟩

variable [m : Machine]

theorem route (p : Arch) (x : Input) (key : CV) (f : U8) (cold : Bool) :
    hash_serial_from p x key f cold = Std.bind (platform.Sme2Turn.take p (decide (16384 ≤ x.val.length))) fun token =>
      hash_serial_on x key f token.platform := by
  have threshold : x.len ≥ 16384#usize ↔ 16384 ≤ x.val.length := by
    rw [ge_iff_le,UScalar.le_equiv,lit]; rfl
  simp only [hash_serial_from,wide_threshold,bind_ok,threshold,platform.Sme2Turn.impl.platform]

theorem selected (_ : Prefetch m) (p : Arch) (x : Input) (key : CV) (f : U8) (cold : Bool) :
    hash_serial_from p x key f cold = Std.bind (platform.Sme2Turn.take p (decide (16384 ≤ x.val.length))) fun token =>
      hash_serial_on x key f token.platform := route p x key f cold

theorem short_route (p : Arch) (x : Input) (key : CV) (f : U8) (cold : Bool) (le : x.val.length ≤ 1024) :
    hash_serial_from p x key f cold = hash_serial_on x key f p := by
  have notWide : ¬(16384 ≤ x.val.length) := by omega
  rw [route, decide_eq_false notWide, local_turn, bind_ok]; rfl
end Serial
