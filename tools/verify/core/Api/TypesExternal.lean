module
public import Aeneas
@[expose] public section
open Aeneas Aeneas.Std
namespace actual_api

abbrev core.mem.maybe_uninit.MaybeUninit (T : Type u) := Option T

/-- Mutable iterator positions are in bytes of the original slice. -/
structure core.slice.iter.ChunksExactMut (T : Type) where
  buf : Slice T
  width : Nat
  offset : Nat

abbrev core.sync.atomic.private.Align1 (_ : Type _) := Unit
abbrev core.sync.atomic.private.Align2 (_ : Type _) := Unit
abbrev core.sync.atomic.private.Align8 (_ : Type _) := Unit

/-- Static atomics are identified by their declared initial value. -/
structure core.sync.atomic.Atomic (T : Type _) (_ : Type _) where
  initial : T

end actual_api
