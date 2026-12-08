import Reference.Upload.Core
import Reference.Upload.Completion
import Reference.Upload.Whole

/-!
# Reference commands: direct uploads

The commands of the direct-upload model, in three modules.

* `Reference.Upload.Core`: `upload-session`, `upload-journal`,
  `upload-complete`, `upload-reaper`, and `upload-cleanup`, for the session
  row, the journal, the whole protocol around one final key, the reaper, and
  the cleanup alarm.
* `Reference.Upload.Completion`: `upload-token`, `upload-restore`,
  `upload-staging`, and `upload-cursor`, for the promotion permission as a
  signed token, a database restore, the staging upload's lifecycle, and the
  reaper's cursor while sessions keep arriving.
* `Reference.Upload.Whole`: `upload-whole`, for the whole protocol: any
  number of sessions on any final keys, with each key's guard, each
  session's staging upload, tokens, backups, and database restores.

Each command's input and output shape is documented above its `run`.
-/

namespace Reference.Upload

/-- The commands this module adds to `hub-model`. -/
def commands : List Reference.Command :=
  [("upload-session", Session.run),
   ("upload-journal", Journal.run),
   ("upload-complete", Complete.run),
   ("upload-reaper", Reaper.run),
   ("upload-cleanup", Cleanup.run),
   ("upload-token", Token.run),
   ("upload-restore", Restore.run),
   ("upload-staging", Staging.run),
   ("upload-cursor", Cursor.run),
   ("upload-whole", Whole.run)]

end Reference.Upload
