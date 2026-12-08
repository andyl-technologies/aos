import Hub.Retention.Text

/-!
# HTTP dates

`If-Modified-Since`, `If-Unmodified-Since`, and `If-Range` carry an HTTP
date. The evaluator of `Hub.Delivery.Http` compares whole Unix seconds; this
module is the parser that produces them from header text and the renderer
that produces `Last-Modified` and the canonical conditional values the Hub
sends to an origin.

## Design

* **Three accepted formats, one emitted format.** `parseHttpDate` accepts
  the fixed-length form `Sun, 06 Nov 1994 08:49:37 GMT`, the obsolete
  RFC 850 form `Sunday, 06-Nov-94 08:49:37 GMT`, and the `asctime` form
  `Sun Nov  6 08:49:37 1994`. `renderHttpDate` emits only the first.
* **Strict.** Names are matched exactly, including case. Every field has a
  fixed width. The calendar date must exist (the day is at most the length
  of its month, with the Gregorian leap rule), the time is at most
  `23:59:59`, and the named weekday must be the weekday of the date. A
  header that fails any check is malformed; the caller omits that
  condition and never substitutes a default date.
* **Years 1900 through 9999.** Outside that range a date is refused, so
  every accepted date has a four-digit year and can be rendered.
* **The two-digit year of the RFC 850 form** is read in the receiver's
  current century and moved back one century if that would put it more than
  50 years after the receiver's clock. That clock reading is an explicit
  argument, `now`; it affects only the obsolete form, and only which
  century is chosen.
* **Day numbers.** A date is converted to a count of days since 1 March of
  year 0 by the usual era arithmetic (`dayNumber`), and back (`civilOfDay`).
  The two are inverse on the accepted range (`civil_spec`), which is what
  makes rendering and parsing inverse.

## What an implementer must do

Parse request dates with `parseHttpDate`, passing the process's own clock
as `now`. Emit dates with `renderHttpDate`. Treat a refusal as "condition
absent".

## Assumptions

None for the fixed-length and `asctime` forms. The century of an RFC 850
date depends on the receiver's clock; two receivers whose clocks differ by
less than the distance to a 50-year boundary agree.

## Theorems

* `civil_spec`: on the accepted range the civil date of a day number is a
  real calendar date between 1900 and 9999 whose day number is the original.
* `parse_render`: rendering a timestamp in range and parsing the text
  returns the timestamp, whatever the receiver's clock.
* `render_injective`: timestamps in range with the same rendering are equal.
* `date_examples`: the three formats of one instant agree, and the range
  ends render as documented.
* `date_refusals`: a wrong weekday, an impossible date, a 24th hour, a
  lower-case name, a wrong zone, and an empty value are refused.
* `rfc850_fifty_years`: exactly fifty years ahead is kept; one second more
  is moved back a century.

Supporting lemmas:

* `era_facts`: the bounds the era arithmetic relies on.
* `digits2_spec`, `digits4_spec`: fixed-width decimal fields read back.
* `weekdayIndex_chars`, `monthIndex_chars`: a rendered name reads back as
  its index.
-/

namespace Hub.Delivery.HttpDate

open Hub.Retention (Text text splitFirst)

/-! ## Range and errors -/

/-- The earliest representable instant: 1 January 1900. -/
def minTimestamp : Int := -2208988800

/-- The latest representable instant: the last second of 9999. -/
def maxTimestamp : Int := 253402300799

/-- Seconds from 1 March of year 0 to 1 January 1970. -/
def epochShift : Nat := 62162035200

/-- Why a date is refused. -/
inductive DateError where
  /-- The text matches none of the three formats. -/
  | invalidSyntax
  /-- The date or time does not exist. -/
  | invalidCalendar
  /-- The named weekday is not the weekday of the date. -/
  | weekdayMismatch
  /-- The year is outside 1900 through 9999. -/
  | outOfRange
  deriving DecidableEq, Repr

/-! ## The calendar -/

/-- The Gregorian leap rule. -/
def isLeap (year : Nat) : Bool :=
  year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)

/-- The number of days in a month; 0 for a month that does not exist. -/
def daysInMonth (year month : Nat) : Nat :=
  if month = 2 then (if isLeap year then 29 else 28)
  else if month = 4 ∨ month = 6 ∨ month = 9 ∨ month = 11 then 30
  else if 1 ≤ month ∧ month ≤ 12 then 31
  else 0

/-- The year counted from March: January and February belong to the
previous one. -/
def marchYear (year month : Nat) : Nat :=
  if month ≤ 2 then year - 1 else year

/-- The month counted from March: March is 0, February is 11. -/
def marchMonth (month : Nat) : Nat :=
  if 2 < month then month - 3 else month + 9

/-- Days from 1 March of year 0 to a date. -/
def dayNumber (year month day : Nat) : Nat :=
  marchYear year month / 400 * 146097
    + (marchYear year month % 400 * 365 + marchYear year month % 400 / 4
      - marchYear year month % 400 / 100
      + ((153 * marchMonth month + 2) / 5 + day - 1))

/-- The year within its 400-year era, from the day within the era. -/
def yearOfEra (dayOfEra : Nat) : Nat :=
  (dayOfEra - dayOfEra / 1460 + dayOfEra / 36524 - dayOfEra / 146096) / 365

/-- The day within the March-based year. -/
def dayOfYear (dayOfEra : Nat) : Nat :=
  dayOfEra - (365 * yearOfEra dayOfEra + yearOfEra dayOfEra / 4 - yearOfEra dayOfEra / 100)

/-- The March-based month of a day number. -/
def marchMonthOf (z : Nat) : Nat :=
  (5 * dayOfYear (z % 146097) + 2) / 153

/-- The calendar month of a day number. -/
def monthOf (z : Nat) : Nat :=
  if marchMonthOf z < 10 then marchMonthOf z + 3 else marchMonthOf z - 9

/-- The day of the month of a day number. -/
def dayOf (z : Nat) : Nat :=
  dayOfYear (z % 146097) - (153 * marchMonthOf z + 2) / 5 + 1

/-- The calendar year of a day number. -/
def yearOf (z : Nat) : Nat :=
  yearOfEra (z % 146097) + z / 146097 * 400 + (if monthOf z ≤ 2 then 1 else 0)

/-- The weekday of a day number: 0 is Sunday. -/
def weekdayOf (z : Nat) : Nat :=
  (z + 3) % 7

/-- Seconds from 1 March of year 0 to a date and time, or a refusal when the
date or time does not exist or the year is out of range. -/
def calendarSeconds (year month day hour minute second : Nat) : Except DateError Nat :=
  if 1900 ≤ year ∧ year ≤ 9999 ∧ 1 ≤ month ∧ month ≤ 12 ∧ 1 ≤ day ∧ day ≤ daysInMonth year month
      ∧ hour ≤ 23 ∧ minute ≤ 59 ∧ second ≤ 59 then
    .ok (dayNumber year month day * 86400 + hour * 3600 + minute * 60 + second)
  else .error .invalidCalendar

/-- The bounds the era arithmetic relies on. For a day within an era: the
year of the era is below 400; the day of the year is defined and at most
365; the March-based month is at most 11; the day of the month is within
the month's length, with day 366 occurring only in a leap year. -/
theorem era_facts (doe : Nat) (bound : doe < 146097) :
    yearOfEra doe ≤ 399 ∧
      365 * yearOfEra doe + yearOfEra doe / 4 - yearOfEra doe / 100 ≤ doe ∧
      dayOfYear doe ≤ 365 ∧ (5 * dayOfYear doe + 2) / 153 ≤ 11 ∧
      (153 * ((5 * dayOfYear doe + 2) / 153) + 2) / 5 ≤ dayOfYear doe ∧
      ((5 * dayOfYear doe + 2) / 153 = 11 → dayOfYear doe - 337 + 1 ≤ 28 ∨
        (dayOfYear doe = 365 ∧ yearOfEra doe % 4 = 3 ∧
          (yearOfEra doe % 100 ≠ 99 ∨ yearOfEra doe = 399))) ∧
      ((5 * dayOfYear doe + 2) / 153 ≠ 11 →
        dayOfYear doe - (153 * ((5 * dayOfYear doe + 2) / 153) + 2) / 5
          < (153 * ((5 * dayOfYear doe + 2) / 153 + 1) + 2) / 5
            - (153 * ((5 * dayOfYear doe + 2) / 153) + 2) / 5) := by
  generalize yoeDef : yearOfEra doe = yoe
  generalize doyDef : dayOfYear doe = doy
  simp only [dayOfYear, yoeDef] at doyDef
  simp only [yearOfEra] at yoeDef
  have centuries : doe / 36524 = 0 ∨ doe / 36524 = 1 ∨ doe / 36524 = 2 ∨ doe / 36524 = 3
      ∨ doe / 36524 = 4 := by omega
  have last : doe / 146096 = 0 ∨ doe / 146096 = 1 := by omega
  have hundreds : yoe / 100 = 0 ∨ yoe / 100 = 1 ∨ yoe / 100 = 2 ∨ yoe / 100 = 3 := by omega
  rcases centuries with c | c | c | c | c <;> rcases last with l | l <;>
    rcases hundreds with h | h | h | h <;> omega

/-- On the accepted range the civil date of a day number is a real calendar
date between 1900 and 9999, and its day number is the original: the two
conversions are inverse. -/
theorem civil_spec {z : Nat} (low : 693901 ≤ z) (high : z ≤ 3652364) :
    1900 ≤ yearOf z ∧ yearOf z ≤ 9999 ∧ 1 ≤ monthOf z ∧ monthOf z ≤ 12 ∧ 1 ≤ dayOf z ∧
      dayOf z ≤ daysInMonth (yearOf z) (monthOf z) ∧
      dayNumber (yearOf z) (monthOf z) (dayOf z) = z := by
  have facts := era_facts (z % 146097) (Nat.mod_lt _ (by omega))
  obtain ⟨yoeBound, yearStart, doyBound, mpBound, monthStart, february, other⟩ := facts
  generalize yoeDef : yearOfEra (z % 146097) = yoe at *
  generalize doyDef : dayOfYear (z % 146097) = doy at *
  have doyIs : doy = z % 146097 - (365 * yoe + yoe / 4 - yoe / 100) := by
    rw [← doyDef, dayOfYear, yoeDef]
  have mpIs : marchMonthOf z = (5 * doy + 2) / 153 := by rw [marchMonthOf, doyDef]
  generalize mpDef : (5 * doy + 2) / 153 = mp at *
  have monthIs : monthOf z = if mp < 10 then mp + 3 else mp - 9 := by rw [monthOf, mpIs]
  have dayIs : dayOf z = doy - (153 * mp + 2) / 5 + 1 := by rw [dayOf, mpIs, doyDef]
  have yearIs : yearOf z = yoe + z / 146097 * 400 + (if monthOf z ≤ 2 then 1 else 0) := by
    rw [yearOf, yoeDef]
  have mpCases : mp = 0 ∨ mp = 1 ∨ mp = 2 ∨ mp = 3 ∨ mp = 4 ∨ mp = 5 ∨ mp = 6 ∨ mp = 7 ∨ mp = 8
      ∨ mp = 9 ∨ mp = 10 ∨ mp = 11 := by omega
  have marchY : marchYear (yearOf z) (monthOf z) = yoe + z / 146097 * 400 := by
    rw [marchYear, yearIs, monthIs]
    by_cases small : mp < 10
    · have late : ¬(mp + 3 ≤ 2) := by omega
      simp only [small, ↓reduceIte, late]; omega
    · have early : mp - 9 ≤ 2 := by omega
      simp only [small, ↓reduceIte, early]; omega
  have marchM : marchMonth (monthOf z) = mp := by
    rw [marchMonth, monthIs]
    by_cases small : mp < 10
    · have late : 2 < mp + 3 := by omega
      simp only [small, ↓reduceIte, late]; omega
    · have early : ¬(2 < mp - 9) := by omega
      simp only [small, ↓reduceIte, early]; omega
  have eraDiv : (yoe + z / 146097 * 400) / 400 = z / 146097 := by omega
  have eraMod : (yoe + z / 146097 * 400) % 400 = yoe := by omega
  have inverse : dayNumber (yearOf z) (monthOf z) (dayOf z) = z := by
    simp only [dayNumber]
    rw [marchY, marchM, dayIs, eraDiv, eraMod]
    omega
  have yearSplit : yearOf z = yoe + z / 146097 * 400 + (if mp < 10 then 0 else 1) := by
    rw [yearIs, monthIs]
    by_cases small : mp < 10
    · have late : ¬(mp + 3 ≤ 2) := by omega
      simp only [small, ↓reduceIte, late]
    · have early : mp - 9 ≤ 2 := by omega
      simp only [small, ↓reduceIte, early]
  have eras : 4 ≤ z / 146097 ∧ z / 146097 ≤ 24 := by omega
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, inverse⟩
  · rw [yearSplit]
    by_cases small : mp < 10
    · simp only [small, ↓reduceIte]; omega
    · simp only [small, ↓reduceIte]; omega
  · rw [yearSplit]
    by_cases small : mp < 10
    · simp only [small, ↓reduceIte]; omega
    · simp only [small, ↓reduceIte]; omega
  · rw [monthIs]; split <;> omega
  · rw [monthIs]; split <;> omega
  · rw [dayIs]; omega
  · rw [dayIs, yearIs, monthIs]
    rcases mpCases with m | m | m | m | m | m | m | m | m | m | m | m
    · subst m; simp [daysInMonth]; omega
    · subst m; simp [daysInMonth]; omega
    · subst m; simp [daysInMonth]; omega
    · subst m; simp [daysInMonth]; omega
    · subst m; simp [daysInMonth]; omega
    · subst m; simp [daysInMonth]; omega
    · subst m; simp [daysInMonth]; omega
    · subst m; simp [daysInMonth]; omega
    · subst m; simp [daysInMonth]; omega
    · subst m; simp [daysInMonth]; omega
    · subst m; simp [daysInMonth]; omega
    · subst m
      have feb := february rfl
      simp only [daysInMonth, isLeap, Nat.reduceLT, ↓reduceIte, Nat.reduceSub, Nat.reduceLeDiff]
      rcases feb with short | ⟨long, cycle, century⟩
      · split <;> omega
      · have leap : ((yoe + z / 146097 * 400 + 1) % 4 == 0 &&
            ((yoe + z / 146097 * 400 + 1) % 100 != 0
              || (yoe + z / 146097 * 400 + 1) % 400 == 0)) = true := by
          simp only [Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq, bne_iff_ne, ne_eq]
          omega
        rw [leap]
        simp only [↓reduceIte]
        omega

/-! ## Names and fixed-width fields -/

/-- The three letters of each weekday, Sunday first. -/
def shortWeekdays : List (Nat × Nat × Nat) :=
  [(83, 117, 110), (77, 111, 110), (84, 117, 101), (87, 101, 100), (84, 104, 117),
    (70, 114, 105), (83, 97, 116)]

/-- The three letters of each month, January first. -/
def months : List (Nat × Nat × Nat) :=
  [(74, 97, 110), (70, 101, 98), (77, 97, 114), (65, 112, 114), (77, 97, 121), (74, 117, 110),
    (74, 117, 108), (65, 117, 103), (83, 101, 112), (79, 99, 116), (78, 111, 118), (68, 101, 99)]

/-- The full weekday names of the RFC 850 form, Sunday first. -/
def longWeekdays : List Text :=
  [text "Sunday", text "Monday", text "Tuesday", text "Wednesday", text "Thursday",
    text "Friday", text "Saturday"]

/-- The position of a value in a list. -/
def position {α : Type} [DecidableEq α] (value : α) : List α → Option Nat
  | [] => none
  | head :: rest => if head = value then some 0 else (position value rest).map (· + 1)

/-- The index of a three-letter weekday. -/
def weekdayIndex (a b c : Nat) : Option Nat :=
  position (a, b, c) shortWeekdays

/-- The index of a three-letter month, January being 0. -/
def monthIndex (a b c : Nat) : Option Nat :=
  position (a, b, c) months

/-- The letters of the weekday with an index. -/
def weekdayChars (index : Nat) : Nat × Nat × Nat :=
  shortWeekdays.getD index (0, 0, 0)

/-- The letters of the month with an index, January being 0. -/
def monthChars (index : Nat) : Nat × Nat × Nat :=
  months.getD index (0, 0, 0)

/-- An ASCII digit. -/
def isDigit (c : Nat) : Bool :=
  decide (48 ≤ c) && decide (c ≤ 57)

/-- A two-digit decimal field. -/
def digits2 (a b : Nat) : Option Nat :=
  if isDigit a && isDigit b then some ((a - 48) * 10 + (b - 48)) else none

/-- A four-digit decimal field. -/
def digits4 (a b c d : Nat) : Option Nat :=
  if isDigit a && isDigit b && isDigit c && isDigit d then
    some ((a - 48) * 1000 + (b - 48) * 100 + (c - 48) * 10 + (d - 48))
  else none

/-- A two-digit field reads back. -/
theorem digits2_spec {n : Nat} (bound : n < 100) :
    digits2 (48 + n / 10) (48 + n % 10) = some n := by
  have first : isDigit (48 + n / 10) = true := by
    simp only [isDigit, Bool.and_eq_true, decide_eq_true_eq]; omega
  have second : isDigit (48 + n % 10) = true := by
    simp only [isDigit, Bool.and_eq_true, decide_eq_true_eq]; omega
  simp only [digits2, first, second, Bool.and_self, ↓reduceIte, Option.some.injEq]
  omega

/-- A four-digit field reads back. -/
theorem digits4_spec {n : Nat} (bound : n < 10000) :
    digits4 (48 + n / 1000) (48 + n / 100 % 10) (48 + n / 10 % 10) (48 + n % 10) = some n := by
  have d1 : isDigit (48 + n / 1000) = true := by
    simp only [isDigit, Bool.and_eq_true, decide_eq_true_eq]; omega
  have d2 : isDigit (48 + n / 100 % 10) = true := by
    simp only [isDigit, Bool.and_eq_true, decide_eq_true_eq]; omega
  have d3 : isDigit (48 + n / 10 % 10) = true := by
    simp only [isDigit, Bool.and_eq_true, decide_eq_true_eq]; omega
  have d4 : isDigit (48 + n % 10) = true := by
    simp only [isDigit, Bool.and_eq_true, decide_eq_true_eq]; omega
  simp only [digits4, d1, d2, d3, d4, Bool.and_self, ↓reduceIte, Option.some.injEq]
  omega

/-- A rendered weekday name reads back as its index. -/
theorem weekdayIndex_chars : ∀ index, index < 7 →
    weekdayIndex (weekdayChars index).1 (weekdayChars index).2.1 (weekdayChars index).2.2
      = some index := by
  decide

/-- A rendered month name reads back as its index. -/
theorem monthIndex_chars : ∀ index, index < 12 →
    monthIndex (monthChars index).1 (monthChars index).2.1 (monthChars index).2.2
      = some index := by
  decide

/-! ## Parsing -/

/-- The fields read from a date, before the calendar check. -/
structure Fields where
  /-- The named weekday, 0 being Sunday. -/
  weekday : Nat
  /-- The year. -/
  year : Nat
  /-- The month, 1 being January. -/
  month : Nat
  /-- The day of the month. -/
  day : Nat
  /-- The hour. -/
  hour : Nat
  /-- The minute. -/
  minute : Nat
  /-- The second. -/
  second : Nat
  deriving DecidableEq, Repr

/-- Checks the calendar and the weekday and returns Unix seconds. -/
def build (fields : Fields) : Except DateError Int :=
  match calendarSeconds fields.year fields.month fields.day fields.hour fields.minute
      fields.second with
  | .error reason => .error reason
  | .ok shifted =>
    if weekdayOf (dayNumber fields.year fields.month fields.day) ≠ fields.weekday then
      .error .weekdayMismatch
    else if (shifted : Int) - epochShift < minTimestamp ∨ maxTimestamp < (shifted : Int) - epochShift
    then .error .outOfRange
    else .ok ((shifted : Int) - epochShift)

/-- Collects optional fields. -/
def fieldsOf (weekday year month day hour minute second : Option Nat) : Except DateError Fields :=
  match weekday, year, month, day, hour, minute, second with
  | some w, some y, some m, some d, some h, some n, some s => .ok ⟨w, y, m + 1, d, h, n, s⟩
  | _, _, _, _, _, _, _ => .error .invalidSyntax

/-- The fixed-length form: `Sun, 06 Nov 1994 08:49:37 GMT`. -/
def parseImf : Text → Except DateError Fields
  | [w1, w2, w3, c1, c2, d1, d2, c3, m1, m2, m3, c4, y1, y2, y3, y4, c5, h1, h2, c6, n1, n2, c7,
      s1, s2, c8, z1, z2, z3] =>
    if c1 = 44 ∧ c2 = 32 ∧ c3 = 32 ∧ c4 = 32 ∧ c5 = 32 ∧ c6 = 58 ∧ c7 = 58 ∧ c8 = 32 ∧ z1 = 71
        ∧ z2 = 77 ∧ z3 = 84 then
      fieldsOf (weekdayIndex w1 w2 w3) (digits4 y1 y2 y3 y4) (monthIndex m1 m2 m3) (digits2 d1 d2)
        (digits2 h1 h2) (digits2 n1 n2) (digits2 s1 s2)
    else .error .invalidSyntax
  | _ => .error .invalidSyntax

/-- The `asctime` form: `Sun Nov  6 08:49:37 1994`. The day is two digits or
a space and one digit. -/
def parseAsctime : Text → Except DateError Fields
  | [w1, w2, w3, c1, m1, m2, m3, c2, d1, d2, c3, h1, h2, c4, n1, n2, c5, s1, s2, c6, y1, y2, y3,
      y4] =>
    if c1 = 32 ∧ c2 = 32 ∧ c3 = 32 ∧ c4 = 58 ∧ c5 = 58 ∧ c6 = 32 then
      fieldsOf (weekdayIndex w1 w2 w3) (digits4 y1 y2 y3 y4) (monthIndex m1 m2 m3)
        (if d1 = 32 then digits2 48 d2 else digits2 d1 d2) (digits2 h1 h2) (digits2 n1 n2)
        (digits2 s1 s2)
    else .error .invalidSyntax
  | _ => .error .invalidSyntax

/-- The civil year of a Unix timestamp. -/
def yearOfTimestamp (timestamp : Int) : Nat :=
  yearOf ((timestamp + epochShift).toNat / 86400)

/-- The instant fifty calendar years after `now`, as shifted seconds: the
same month, day, and time in the year fifty later, with 29 February moved
to the 28th. Nothing when that year is past 9999. -/
def fiftyYearsAfter (now : Int) : Option Nat :=
  let z := (now + epochShift).toNat / 86400
  let secondOfDay := (now + epochShift).toNat % 86400
  if 9999 < yearOf z + 50 then none
  else
    some (dayNumber (yearOf z + 50) (monthOf z)
        (min (dayOf z) (daysInMonth (yearOf z + 50) (monthOf z))) * 86400 + secondOfDay)

/-- The obsolete RFC 850 form: `Sunday, 06-Nov-94 08:49:37 GMT`. The year
is read in the century of `now` and moved back a century when that is more
than fifty years after `now`. -/
def parseRfc850 (value : Text) (now : Int) : Except DateError Fields :=
  match splitFirst 44 value with
  | (_, none) => .error .invalidSyntax
  | (dayName, some tail) =>
    if dayName.length < 6 then .error .invalidSyntax
    else
      match tail with
      | [c0, d1, d2, c1, m1, m2, m3, c2, y1, y2, c3, h1, h2, c4, n1, n2, c5, s1, s2, c6, z1, z2,
          z3] =>
        if c0 = 32 ∧ c1 = 45 ∧ c2 = 45 ∧ c3 = 32 ∧ c4 = 58 ∧ c5 = 58 ∧ c6 = 32 ∧ z1 = 71
            ∧ z2 = 77 ∧ z3 = 84 then
          match digits2 y1 y2, monthIndex m1 m2 m3, digits2 d1 d2, digits2 h1 h2, digits2 n1 n2,
              digits2 s1 s2 with
          | some short, some m, some d, some h, some n, some s =>
            match calendarSeconds (yearOfTimestamp now / 100 * 100 + short) (m + 1) d h n s with
            | .error reason => .error reason
            | .ok candidate =>
              match position dayName longWeekdays with
              | none => .error .invalidSyntax
              | some w =>
                let year := yearOfTimestamp now / 100 * 100 + short
                match fiftyYearsAfter now with
                | some limit =>
                  .ok ⟨w, if limit < candidate then year - 100 else year, m + 1, d, h, n, s⟩
                | none => .ok ⟨w, year, m + 1, d, h, n, s⟩
          | _, _, _, _, _, _ => .error .invalidSyntax
        else .error .invalidSyntax
      | _ => .error .invalidSyntax

/-- Parses an HTTP date in any of the three formats to Unix seconds. `now`
is the receiver's own clock, used only for the two-digit year of the
obsolete form. -/
def parseHttpDate (value : Text) (now : Int) : Except DateError Int :=
  match
    (if value.length = 29 ∧ (value.drop 3).take 2 = [44, 32] then parseImf value
    else if value.contains 44 then parseRfc850 value now
    else parseAsctime value) with
  | .error reason => .error reason
  | .ok fields => build fields

/-! ## Rendering -/

/-- The canonical fixed-length text of a Unix timestamp in range. -/
def renderHttpDate (timestamp : Int) : Text :=
  let z := (timestamp + epochShift).toNat / 86400
  let secondOfDay := (timestamp + epochShift).toNat % 86400
  [(weekdayChars (weekdayOf z)).1, (weekdayChars (weekdayOf z)).2.1,
    (weekdayChars (weekdayOf z)).2.2, 44, 32,
    48 + dayOf z / 10, 48 + dayOf z % 10, 32,
    (monthChars (monthOf z - 1)).1, (monthChars (monthOf z - 1)).2.1,
    (monthChars (monthOf z - 1)).2.2, 32,
    48 + yearOf z / 1000, 48 + yearOf z / 100 % 10, 48 + yearOf z / 10 % 10, 48 + yearOf z % 10, 32,
    48 + secondOfDay / 3600 / 10, 48 + secondOfDay / 3600 % 10, 58,
    48 + secondOfDay % 3600 / 60 / 10, 48 + secondOfDay % 3600 / 60 % 10, 58,
    48 + secondOfDay % 60 / 10, 48 + secondOfDay % 60 % 10, 32, 71, 77, 84]

/-- Rendering a timestamp in range and parsing the text returns the
timestamp, whatever the receiver's clock. -/
theorem parse_render {timestamp : Int} (low : minTimestamp ≤ timestamp)
    (high : timestamp ≤ maxTimestamp) (now : Int) :
    parseHttpDate (renderHttpDate timestamp) now = .ok timestamp := by
  simp only [minTimestamp, maxTimestamp] at low high
  generalize shiftedDef : (timestamp + epochShift).toNat = shifted
  have shiftedIs : (shifted : Int) = timestamp + 62162035200 := by
    rw [← shiftedDef]; simp only [epochShift]; omega
  have zLow : 693901 ≤ shifted / 86400 := by omega
  have zHigh : shifted / 86400 ≤ 3652364 := by omega
  obtain ⟨yLow, yHigh, mLow, mHigh, dLow, dHigh, inverse⟩ := civil_spec zLow zHigh
  have dSmall : dayOf (shifted / 86400) < 100 := by
    have : daysInMonth (yearOf (shifted / 86400)) (monthOf (shifted / 86400)) ≤ 31 := by
      simp only [daysInMonth]
      split
      · split <;> omega
      · split
        · omega
        · split <;> omega
    omega
  have weekday := weekdayIndex_chars (weekdayOf (shifted / 86400))
    (by simp only [weekdayOf]; omega)
  have month := monthIndex_chars (monthOf (shifted / 86400) - 1) (by omega)
  have dayField := digits2_spec dSmall
  have yearField := digits4_spec (show yearOf (shifted / 86400) < 10000 by omega)
  have hourField := digits2_spec (show shifted % 86400 / 3600 < 100 by omega)
  have minuteField := digits2_spec (show shifted % 86400 % 3600 / 60 < 100 by omega)
  have secondField := digits2_spec (show shifted % 86400 % 60 < 100 by omega)
  have monthBack : monthOf (shifted / 86400) - 1 + 1 = monthOf (shifted / 86400) := by omega
  have calendar : calendarSeconds (yearOf (shifted / 86400)) (monthOf (shifted / 86400))
      (dayOf (shifted / 86400)) (shifted % 86400 / 3600) (shifted % 86400 % 3600 / 60)
      (shifted % 86400 % 60) = .ok shifted := by
    have guard : 1900 ≤ yearOf (shifted / 86400) ∧ yearOf (shifted / 86400) ≤ 9999 ∧
        1 ≤ monthOf (shifted / 86400) ∧ monthOf (shifted / 86400) ≤ 12 ∧
        1 ≤ dayOf (shifted / 86400) ∧
        dayOf (shifted / 86400) ≤ daysInMonth (yearOf (shifted / 86400)) (monthOf (shifted / 86400))
        ∧ shifted % 86400 / 3600 ≤ 23 ∧ shifted % 86400 % 3600 / 60 ≤ 59 ∧
        shifted % 86400 % 60 ≤ 59 :=
      ⟨yLow, yHigh, mLow, mHigh, dLow, dHigh, by omega, by omega, by omega⟩
    simp only [calendarSeconds, guard, and_self, ↓reduceIte, inverse, Except.ok.injEq]
    omega
  simp only [renderHttpDate, parseHttpDate, shiftedDef, List.length_cons, List.length_nil,
    List.drop_succ_cons, List.drop_zero, List.take_succ_cons, List.take_zero, and_self, ↓reduceIte,
    parseImf, weekday, month, dayField, yearField, hourField, minuteField, secondField, fieldsOf,
    monthBack, build, calendar, inverse, ne_eq, not_true_eq_false]
  have inRange : ¬((shifted : Int) - epochShift < minTimestamp ∨
      maxTimestamp < (shifted : Int) - epochShift) := by
    simp only [epochShift, minTimestamp, maxTimestamp]; omega
  simp only [inRange, ↓reduceIte, Except.ok.injEq]
  simp only [epochShift]; omega

/-- Timestamps in range with the same rendering are equal. -/
theorem render_injective {a b : Int} (lowA : minTimestamp ≤ a) (highA : a ≤ maxTimestamp)
    (lowB : minTimestamp ≤ b) (highB : b ≤ maxTimestamp)
    (same : renderHttpDate a = renderHttpDate b) : a = b := by
  have first := parse_render lowA highA 0
  have second := parse_render lowB highB 0
  rw [same, second] at first
  exact (Except.ok.inj first).symm

/-! ## Examples -/

/-- The parsed timestamp of a literal, or nothing. -/
def parsed (literal : String) (now : Int) : Option Int :=
  match parseHttpDate (text literal) now with
  | .ok timestamp => some timestamp
  | .error _ => none

/-- The refusal of a literal, or nothing if it is accepted. -/
def refusal (literal : String) (now : Int) : Option DateError :=
  match parseHttpDate (text literal) now with
  | .ok _ => none
  | .error reason => some reason

/-- The three formats of one instant agree, the canonical rendering is the
fixed-length form, and the ends of the range render as documented. The
receiver's clock here is 1 August 2026. -/
theorem date_examples :
    parsed "Sun, 06 Nov 1994 08:49:37 GMT" 1785542400 = some 784111777 ∧
      parsed "Sunday, 06-Nov-94 08:49:37 GMT" 1785542400 = some 784111777 ∧
      parsed "Sun Nov  6 08:49:37 1994" 1785542400 = some 784111777 ∧
      renderHttpDate 784111777 = text "Sun, 06 Nov 1994 08:49:37 GMT" ∧
      renderHttpDate minTimestamp = text "Mon, 01 Jan 1900 00:00:00 GMT" ∧
      renderHttpDate maxTimestamp = text "Fri, 31 Dec 9999 23:59:59 GMT" ∧
      parsed "Tue, 29 Feb 2000 00:00:00 GMT" 0 = some 951782400 := by
  decide

/-- Refused dates: a weekday that is not the date's, 31 February, 29
February of a year that is not a leap year, a 24th hour, a lower-case name,
a zone other than GMT, an empty value, and a year before 1900. -/
theorem date_refusals :
    refusal "Mon, 06 Nov 1994 08:49:37 GMT" 0 = some .weekdayMismatch ∧
      refusal "Sun, 31 Feb 1994 08:49:37 GMT" 0 = some .invalidCalendar ∧
      refusal "Thu, 29 Feb 1900 00:00:00 GMT" 0 = some .invalidCalendar ∧
      refusal "Sun, 06 Nov 1994 24:49:37 GMT" 0 = some .invalidCalendar ∧
      refusal "sun, 06 Nov 1994 08:49:37 GMT" 0 = some .invalidSyntax ∧
      refusal "Sun, 06 Nov 1994 08:49:37 UTC" 0 = some .invalidSyntax ∧
      refusal "" 0 = some .invalidSyntax ∧
      refusal "Sun, 31 Dec 1899 23:59:59 GMT" 0 = some .invalidCalendar := by
  decide

/-- With the receiver's clock at noon on 1 August 2026, the two-digit year
`76` exactly fifty years ahead stays 2076, and one second later it is read
as 1976. -/
theorem rfc850_fifty_years :
    parsed "Saturday, 01-Aug-76 12:00:00 GMT" 1785585600 = some 3363508800 ∧
      parsed "Sunday, 01-Aug-76 12:00:01 GMT" 1785585600 = some 207748801 := by
  decide

end Hub.Delivery.HttpDate
