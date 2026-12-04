##! lib/trivial.nix — Basic utility functions
##!
##! Pure functions with no dependencies on other library modules.
{
  ## Returns a function that always returns its first argument.
  ## # Type
  ## `a -> b -> a`
  const = x: _: x;

  ## Swap the order of arguments to a binary function.
  ## # Type
  ## `(a -> b -> c) -> b -> a -> c`
  flip = f: a: b:
    f b a;

  ## Compose a list of functions, applying left to right.
  ##
  ## `pipe x [f g h] == h (g (f x))`
  ## # Type
  ## `a -> [a -> a] -> a`
  pipe = x: fns: builtins.foldl' (acc: f: f acc) x fns;

  ## Apply a function if the value is not null, otherwise return null.
  ## # Type
  ## `(a -> b) -> a | null -> b | null`
  mapNullable = f: v:
    if v == null
    then null
    else f v;

  ## Throw an error if condition is false, otherwise return the value.
  ## # Type
  ## `bool -> string -> a -> a`
  throwIfNot = cond: msg: val:
    if cond
    then val
    else throw msg;

  ## Convert a non-negative integer to a lowercase hex string.
  ## # Type
  ## `int -> string`
  toHexString = let
    hexDigit = d:
      if d < 10
      then builtins.toString d
      else builtins.elemAt ["a" "b" "c" "d" "e" "f"] (d - 10);
    go = n:
      if n < 16
      then hexDigit n
      else go (n / 16) + hexDigit (n - (n / 16) * 16);
  in
    n:
      if n == 0
      then "0"
      else go n;

  ## Check whether a value is a Nix derivation. A derivation is an attrset
  ## whose `type` attribute is the string `"derivation"`.
  ## # Type
  ## `a -> bool`
  isDerivation = x: (x.type or null) == "derivation";
}
