import Lean.Data.Json
import Std.Data.HashMap
import Sandbox

/-!
# JSON for the reference executable

The model's text is a list of characters; JSON carries strings. These are
the conversions and the small readers every command uses.
-/

open Lean Sandbox

namespace Reference

/-- A string as model text. -/
def text (s : String) : Text := s.toList

/-- Model text as a string. -/
def str (t : Text) : String := String.ofList t

def textJson (t : Text) : Json := Json.str (str t)

def textsJson (ts : List Text) : Json := Json.arr (ts.map textJson).toArray

/-- A field that may be absent. -/
def fieldOpt (τ : Type) [FromJson τ] (j : Json) (key : String) : Option τ :=
  (j.getObjValAs? τ key).toOption

/-- A field with a default. -/
def fieldOr (τ : Type) [FromJson τ] (j : Json) (key : String) (default : τ) : τ :=
  (fieldOpt τ j key).getD default

/-- A required text field. -/
def textField (j : Json) (key : String) : Except String Text :=
  text <$> j.getObjValAs? String key

def textOpt (j : Json) (key : String) : Option Text :=
  (fieldOpt String j key).map text

/-- A list field; absent means empty. -/
def items (j : Json) (key : String) : List Json :=
  fieldOr (List Json) j key []

def textItems (j : Json) (key : String) : List Text :=
  (fieldOr (List String) j key []).map text

/-- A name with an optional subject, as an object. -/
def coded (label : String) (code : Text × Option Text) : Json :=
  Json.mkObj ((label, textJson code.1) ::
    match code.2 with
    | some subject => [("subject", textJson subject)]
    | none => [])

end Reference
