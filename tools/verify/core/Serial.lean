import Platform

/-! Join the platform-independent tree, actual kernel dictionary and
    serial startup. No parallel service or assumed serial digest. -/
open Aeneas Aeneas.Std Result actual_api OneBlock Walk
namespace Serial

structure Lower (m : Machine) : Prop where
  acquisition : Acquires m
  prefetch : Prefetch m
  compress : Compression m
  one : Single m
  batches : Many m

theorem consistent (p : Arch) : Lower (reference p) ∧ @platform.Platform.detect (reference p) = ok p := by
  have det : @platform.Platform.detect (reference p) = ok p := Launch.published (reference p) 0#u8 p rfl
  refine ⟨⟨⟨⟨p,det⟩,takeReference p⟩,prefetchReference p,?_,?_,manyReference p⟩,det⟩
  · exact fun _ _ _ _ => rfl
  · exact fun _ _ _ => rfl

variable [m : Machine]

/-- The chunk-root worker is needed only when the input fits one chunk.
    For larger inputs, the root digest is computed by the ordered parent. -/
theorem on_platform (x : Input) (key : CV) (f : U8) (p : Arch)
    (short : x.val.length ≤ 1024 → Single m) (native : Compression m) (batch : Many m) :
    ∃ h, hash_serial_on x key f p = ok h ∧ h.val.map byte =
      (Blake3.blake3 (words key) f.val.toUInt32 (bytes x.val) 32).data.toList := by
  let k : K := ⟨key,f,p⟩
  have laws : Laws (kernels m) k (width p) (domain k) x.val.length := by
    refine ⟨⟨batches batch k _,?_⟩,(degree k).1,(degree k).2,parent native k⟩
    intro y len fits
    exact (single_call k y).trans (short (len ▸ fits) k y fits)
  obtain ⟨h,run,post⟩ := Walk.hash x laws
  refine ⟨h,?_,post⟩
  unfold k kernels at run
  rw [hash_serial_on,run,bind_ok]

theorem from_platform (lower : Lower m) (x : Input) (key : CV) (f : U8) (p : Arch) (cold : Bool) :
    ∃ h, hash_serial_from p x key f cold = ok h ∧ h.val.map byte =
      (Blake3.blake3 (words key) f.val.toUInt32 (bytes x.val) 32).data.toList := by
  obtain ⟨token,got⟩ := lower.acquisition.2 p (decide (16384 ≤ x.val.length))
  rw [selected lower.prefetch,got,bind_ok]
  exact on_platform _ _ _ _ (fun _ => lower.one) lower.compress lower.batches

theorem cold (lower : Lower m) (x : Input) (key : CV) (f : U8) :
    ∃ h, hash_serial_cold x key f = ok h ∧ h.val.map byte =
      (Blake3.blake3 (words key) f.val.toUInt32 (bytes x.val) 32).data.toList := by
  obtain ⟨p,detected⟩ := lower.acquisition.1
  rw [hash_serial_cold,detected,bind_ok]
  exact from_platform lower x key f p true

theorem regular (lower : Lower m) (x : Input) (key : CV) (f : U8) :
    ∃ h, hash_serial x key f = ok h ∧ h.val.map byte =
      (Blake3.blake3 (words key) f.val.toUInt32 (bytes x.val) 32).data.toList := by
  obtain ⟨p,detected⟩ := lower.acquisition.1
  rw [hash_serial,detected,bind_ok]
  exact from_platform lower x key f p false

end Serial
