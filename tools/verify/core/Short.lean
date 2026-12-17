import Modes

/-! Short serial hashing (0..=1,024 bytes per message and separately per raw
    derive-key context) needs only successful platform detection and `Single`.
    No `Sme2Turn::take`, prefetch, in-place parent compression, or batch worker
    premise is used anywhere on this path. -/
open Aeneas Aeneas.Std Result actual_api OneBlock Walk Checked
namespace Serial

def ShortMode : Mode → Prop
  | .DeriveKey c => c.val.length ≤ 1024
  | _ => True

private theorem iv : words IV = Blake3.IV := by
  apply Vector.toList_inj.mp; rw [words_list, IV]; rfl

variable [m : Machine]

theorem short_on (one : Single m) (p : Arch) (x : Input) (le : x.val.length ≤ 1024) (key : CV) (f : U8) :
    ∃ h, hash_serial_on x key f p = ok h ∧ h.val.map byte =
      (Blake3.blake3 (words key) f.val.toUInt32 (bytes x.val) 32).data.toList := by
  let k : K := ⟨key, f, p⟩
  have fit : x.len ≤ CHUNK_LEN := (UScalar.le_equiv ..).mpr (by rw [CHUNK_LEN, lit]; simpa using le)
  have oneChunk : count x = 1 := by unfold count; omega
  refine ⟨digest (chunk (domain k) x 0 0), ?_, ?_⟩
  · have call : tree.PlatformKernels.Insts.Blake3_servil_coreTreeKernels.chunk_root k x =
        ok (digest (chunk (domain k) x 0 0)) :=
      (single_call k x).trans (one k x le)
    simp only [hash_serial_on, tree.hash, fit, ↓reduceIte]
    change Std.bind (tree.PlatformKernels.Insts.Blake3_servil_coreTreeKernels.chunk_root k x) ok = _
    rw [call, bind_ok]
  · rw [Walk.digest_spec, ← Walk.leaf (domain k) x 0 (count_pos x), ← oneChunk, ← Walk.at_root (domain k) x]; rfl

theorem short_from (one : Single m) (p : Arch) (x : Input) (le : x.val.length ≤ 1024)
    (key : CV) (f : U8) (cold : Bool) :
    ∃ h, hash_serial_from p x key f cold = ok h ∧ h.val.map byte =
      (Blake3.blake3 (words key) f.val.toUInt32 (bytes x.val) 32).data.toList := by
  rw [short_route p x key f cold le]
  exact short_on one p x le key f

theorem short_cold (ready : Launch.Ready m) (one : Single m) (x : Input) (le : x.val.length ≤ 1024)
    (key : CV) (f : U8) :
    ∃ h, hash_serial_cold x key f = ok h ∧ h.val.map byte =
      (Blake3.blake3 (words key) f.val.toUInt32 (bytes x.val) 32).data.toList := by
  obtain ⟨p, detected⟩ := ready
  rw [hash_serial_cold, detected, bind_ok]
  exact short_from one p x le key f true

theorem short_regular (ready : Launch.Ready m) (one : Single m) (x : Input) (le : x.val.length ≤ 1024)
    (key : CV) (f : U8) :
    ∃ h, hash_serial x key f = ok h ∧ h.val.map byte =
      (Blake3.blake3 (words key) f.val.toUInt32 (bytes x.val) 32).data.toList := by
  obtain ⟨p, detected⟩ := ready
  rw [hash_serial, detected, bind_ok]
  exact short_from one p x le key f false

theorem short_context (ready : Launch.Ready m) (one : Single m) (c : Str) (le : c.val.length ≤ 1024) :
    ∃ ck, throughput.context_key c = ok ck ∧ bytes ck.val =
      Blake3.blake3 Blake3.IV Blake3.DERIVE_KEY_CONTEXT (bytes c.val) 32 := by
  let s : Slice U8 := c
  have utf8 : core.str.Str.as_bytes c = ok s := rfl
  obtain ⟨h, run, post⟩ := short_regular ready one s le IV 32#u8
  refine ⟨h, ?_, ?_⟩
  · simp only [throughput.context_key, utf8,
      show DERIVE_KEY_CONTEXT = ok 32#u8 by rw [DERIVE_KEY_CONTEXT]; rfl, bind_ok, run, ContextKey.from_bytes]
  · apply ByteArray.ext; apply Array.toList_inj.mp
    rw [data, post, iv]; rfl

theorem short_domain (ready : Launch.Ready m) (one : Single m) (mode : Mode) (fits : ShortMode mode) :
    ∃ d, actual_api.domain.Domain.from_mode mode = ok d ∧
      words d.key = (modeDomain mode).key ∧ d.flags.val.toUInt32 = (modeDomain mode).mode := by
  have keyed : KEYED_HASH = ok 16#u8 := by rw [KEYED_HASH]; rfl
  have derive : DERIVE_KEY_MATERIAL = ok 64#u8 := by rw [DERIVE_KEY_MATERIAL]; rfl
  cases mode with
  | Plain => exact ⟨⟨IV, 0#u8⟩, rfl, iv, rfl⟩
  | Keyed k =>
    refine ⟨⟨KeyLoad.cv k, 16#u8⟩, ?_, KeyLoad.layout k, rfl⟩
    simp only [actual_api.domain.Domain.from_mode, KeyLoad.load, keyed, bind_ok]
  | DeriveKey c =>
    obtain ⟨ck, run, spec⟩ := short_context ready one c fits
    refine ⟨⟨KeyLoad.cv ck, 64#u8⟩, ?_, ?_, rfl⟩
    · simp only [actual_api.domain.Domain.from_mode, run, ContextKey.as_bytes, KeyLoad.load, derive, bind_ok]
    · rw [KeyLoad.layout, spec]; rfl
  | DeriveKeyWith ck =>
    refine ⟨⟨KeyLoad.cv ck, 64#u8⟩, ?_, KeyLoad.layout ck, rfl⟩
    simp only [actual_api.domain.Domain.from_mode, ContextKey.as_bytes, KeyLoad.load, derive, bind_ok]

theorem short_key (ready : Launch.Ready m) (one : Single m) (mode : Mode) (fits : ShortMode mode)
    (room : Option CV) :
    ∃ k f, Mode.key mode room = ok ((k, f), match mode with | .Plain => room | _ => some k) ∧
      words k = (modeDomain mode).key ∧ f.val.toUInt32 = (modeDomain mode).mode := by
  obtain ⟨d, run, k, f⟩ := short_domain ready one mode fits
  have args : Mode.key_and_flags mode = ok (d.key, d.flags) := by
    simp only [Mode.key_and_flags, run, bind_ok, actual_api.domain.Domain.impl.key, actual_api.domain.Domain.impl.flags]
  cases mode with
  | Plain => exact ⟨IV, 0#u8, rfl, iv, rfl⟩
  | _ =>
    refine ⟨d.key, d.flags, ?_, k, f⟩
    simp only [Mode.key, args, core.mem.maybe_uninit.MaybeUninit.write, bind_ok, uncurry_apply_pair]

theorem short_hash_with (ready : Launch.Ready m) (one : Single m) (mode : Mode) (fits : ShortMode mode)
    (x : Input) (le : x.val.length ≤ 1024) :
    ∃ h, convenience.hash_with mode x = ok h ∧
      h.val.map byte = (Blake3.blake3 (modeDomain mode).key (modeDomain mode).mode (bytes x.val) 32).data.toList := by
  obtain ⟨k, f, start, w, tag⟩ := short_key ready one mode fits none
  obtain ⟨h, run, post⟩ := short_cold ready one x le k f
  refine ⟨h, ?_, by rw [post, w, tag]⟩
  simp only [convenience.hash_with, core.mem.maybe_uninit.MaybeUninit.uninit, bind_ok, start, uncurry_apply_pair, run]

theorem short_hash (ready : Launch.Ready m) (one : Single m) (x : Input) (le : x.val.length ≤ 1024) :
    ∃ h, convenience.hash x = ok h ∧ h.val.map byte = (Blake3.hash (bytes x.val) 32).data.toList := by
  obtain ⟨h, run, post⟩ := short_cold ready one x le IV 0#u8
  refine ⟨h, run, ?_⟩
  rw [post, iv]; rfl

end Serial
