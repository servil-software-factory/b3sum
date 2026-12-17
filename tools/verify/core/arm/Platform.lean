import Service

/-! Arm: four batch services. The two shortcuts may decline. The optional
    prefetch is a call, not a content or timing hypothesis. -/
open Aeneas Aeneas.Std Result actual_api Walk Checked
namespace Serial
open tree.PlatformKernels.Insts

theorem degree (k : K) :
    Blake3_servil_coreTreeKernels.degree k = ok (width k.platform) ∧ Degree (width k.platform).val := by
  unfold Blake3_servil_coreTreeKernels.degree platform.Platform.simd_degree
  cases k.platform
  · exact ⟨rfl,by decide,by decide,4,rfl⟩
  · exact ⟨rfl,by decide,by decide,7,rfl⟩

def Many (m : Machine) : Prop := ∀ k stop, Batches (kernels m) k (width k.platform) (domain k) stop

theorem batches {m : Machine} (service : Many m) (k : K) (stop : Nat) :
    Batches (kernels m) k (width k.platform) (domain k) stop := service k stop

theorem manyReference (p : Arch) : Many (reference p) := by
  intro k stop
  have h := realized (domain k) _ stop (degree k).2
  exact ⟨⟨h.chunks,h.parents⟩,h.subtree,h.children⟩

private theorem bounds : (CHUNK_LEN + 1#usize = ok 1025#usize ∧
    Usize.wrapping_add CHUNK_LEN 1#usize = 1025#usize) ∧ PREFETCH_BELOW = ok 65536#usize := by
  obtain ⟨i,add,v⟩ := Walk.plus CHUNK_LEN 1#usize (Walk.small (by rw [CHUNK_LEN,lit,lit]; decide))
  have z : i = 1025#usize := UScalar.eq_of_val_eq (by rw [v,CHUNK_LEN,lit,lit,lit])
  obtain ⟨j,prod,w⟩ := Walk.limit 64#usize (by decide)
  have e : j = 65536#usize := UScalar.eq_of_val_eq w
  rw [CHUNK_LEN] at prod
  rw [PREFETCH_BELOW,prod.1,e,← z]; exact ⟨add,rfl⟩

private theorem test (n : Usize) :
    core.ops.range.Range.contains core.cmp.PartialOrdUsize core.cmp.PartialOrdUsize core.cmp.PartialOrdUsize
      ⟨1025#usize,65536#usize⟩ n = ok (decide (1025 ≤ n.val ∧ n.val < 65536)) := by
  by_cases pos : 1025 ≤ n.val <;>
    simp [core.ops.range.Range.contains,liftFun2,core.cmp.impls.PartialOrdUsize.le,
      core.cmp.impls.PartialOrdUsize.lt,pos]

def Prefetch (m : Machine) : Prop := ∀ n p, 1025 ≤ n.val ∧ n.val < 65536 → m.prefetch n p false = ok ()

theorem prefetchReference (p : Arch) : Prefetch (reference p) := fun _ _ _ => rfl

/-- Successful acquisition can select a *different* platform. -/
def Acquires (m : Machine) : Prop := Launch.Ready m ∧
  ∀ p big, ∃ token, @platform.Sme2Turn.take m p big = ok token

/-- Small requests never touch the SME2 busy flag; even failing atomics succeed. -/
theorem local_turn [m : Machine] (p : Arch) : platform.Sme2Turn.take p false = ok (turn p) := by
  simp [platform.Sme2Turn.take, turn]

theorem takeReference (p q : Arch) (big : Bool) :
    ∃ token, @platform.Sme2Turn.take (reference p) q big = ok token := by
  cases big
  · exact ⟨turn q, @local_turn (reference p) q⟩
  · cases q
    · exact ⟨turn .NEON, by simp [platform.Sme2Turn.take, turn]⟩
    · have h1 : (reference p).busy ⟨false⟩ .Relaxed = ok false := rfl
      have h2 : (reference p).markBusy ⟨false⟩ true .Relaxed = ok () := rfl
      exact ⟨⟨.SME2, true⟩, by
        simp [platform.Sme2Turn.take, platform.SME2_BUSY, core.sync.atomic.AtomicBoolAlign1U8.new,
          core.sync.atomic.AtomicBoolAlign1U8.load, core.sync.atomic.AtomicBoolAlign1U8.store, h1, h2]⟩

variable [m : Machine]

/-- No success assumptions. Check the cold bit, both endpoints, the
    platform of the acquired turn, the flag and failure propagation. -/
theorem route (p : Arch) (x : Input) (key : CV) (f : U8) (cold : Bool) :
    hash_serial_from p x key f cold = Std.bind (platform.Sme2Turn.take p (decide (16384 ≤ x.val.length))) fun token => (do
      if cold then
        if 1025 ≤ x.val.length ∧ x.val.length < 65536 then m.prefetch x.len token.platform false else ok ()
      else ok ()
      hash_serial_on x key f token.platform) := by
  have threshold : x.len ≥ 16384#usize ↔ 16384 ≤ x.val.length := by
    rw [ge_iff_le,UScalar.le_equiv,lit]; rfl
  simp only [hash_serial_from,wide_threshold,bind_ok,threshold,
    bounds,Std.lift,test,decide_eq_true_eq,platform.Sme2Turn.impl.platform,prefetch_cold,
    show x.len.val = x.val.length by simp]

theorem selected (hint : Prefetch m) (p : Arch) (x : Input) (key : CV) (f : U8) (cold : Bool) :
    hash_serial_from p x key f cold = Std.bind (platform.Sme2Turn.take p (decide (16384 ≤ x.val.length))) fun token =>
      hash_serial_on x key f token.platform := by
  rw [route]; congr 1; funext token
  by_cases inRange : 1025 ≤ x.val.length ∧ x.val.length < 65536
  · simp [inRange,hint x.len token.platform inRange]
  · simp [inRange]

theorem short_route (p : Arch) (x : Input) (key : CV) (f : U8) (cold : Bool) (le : x.val.length ≤ 1024) :
    hash_serial_from p x key f cold = hash_serial_on x key f p := by
  have notWide : ¬(16384 ≤ x.val.length) := by omega
  have notPre : ¬(1025 ≤ x.val.length ∧ x.val.length < 65536) := by omega
  rw [route, decide_eq_false notWide, local_turn, bind_ok]
  simp [turn, notPre]
end Serial
