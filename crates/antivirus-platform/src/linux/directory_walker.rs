use std::fs;
use std::path::PathBuf;

use antivirus_application::error::FileAccessError;
use antivirus_application::ports::{DirectoryWalker, WalkItem};
use antivirus_domain::file::FilePath;

use super::file_reader::map_open_error;

/// Parcours de dossiers Linux (voir ADR-011).
///
/// Itératif, sans suivre les liens symboliques. Seuls les fichiers réguliers
/// sont rendus ; liens, tubes, sockets et périphériques sont ignorés.
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxDirectoryWalker;

fn file_path(path: PathBuf) -> FilePath {
    FilePath::new(path).expect("un chemin issu de l'OS n'est ni vide ni contient NUL")
}

impl DirectoryWalker for LinuxDirectoryWalker {
    fn walk(
        &self,
        root: &FilePath,
        visit: &mut dyn FnMut(WalkItem),
    ) -> Result<(), FileAccessError> {
        // symlink_metadata ne suit pas le lien : on voit le lien lui-même.
        let meta = fs::symlink_metadata(root.as_path()).map_err(map_open_error)?;
        if meta.file_type().is_symlink() {
            return Err(FileAccessError::SymbolicLink);
        }
        if !meta.is_dir() {
            return Err(FileAccessError::NotADirectory);
        }

        let mut pending = vec![root.as_path().to_path_buf()];
        while let Some(dir) = pending.pop() {
            let entries = match fs::read_dir(&dir) {
                Ok(entries) => entries,
                Err(e) if dir.as_path() == root.as_path() => return Err(map_open_error(e)),
                Err(e) => {
                    visit(WalkItem::Unreadable {
                        path: file_path(dir),
                        error: map_open_error(e),
                    });
                    continue;
                }
            };

            for entry in entries {
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(e) => {
                        // On s'arrête sur ce dossier : l'itérateur pourrait échouer en boucle.
                        visit(WalkItem::Unreadable {
                            path: file_path(dir.clone()),
                            error: map_open_error(e),
                        });
                        break;
                    }
                };
                let path = entry.path();
                // DirEntry::file_type ne suit pas les liens symboliques.
                match entry.file_type() {
                    Ok(t) if t.is_dir() => pending.push(path),
                    Ok(t) if t.is_file() => visit(WalkItem::File(file_path(path))),
                    Ok(_) => {}
                    Err(e) => visit(WalkItem::Unreadable {
                        path: file_path(path),
                        error: map_open_error(e),
                    }),
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;
    use std::path::Path;

    use super::*;

    fn touch(path: &Path) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, b"x").unwrap();
    }

    fn collect(root: &Path) -> Result<Vec<WalkItem>, FileAccessError> {
        let mut items = Vec::new();
        LinuxDirectoryWalker.walk(&FilePath::new(root).unwrap(), &mut |i| items.push(i))?;
        Ok(items)
    }

    fn files(root: &Path) -> Vec<PathBuf> {
        let mut found: Vec<PathBuf> = collect(root)
            .unwrap()
            .into_iter()
            .filter_map(|i| match i {
                WalkItem::File(p) => Some(p.as_path().to_path_buf()),
                WalkItem::Unreadable { .. } => None,
            })
            .collect();
        found.sort();
        found
    }

    #[test]
    fn finds_files_recursively() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        touch(&r.join("a"));
        touch(&r.join("d1/b"));
        touch(&r.join("d1/d2/c"));
        assert_eq!(
            files(r),
            vec![r.join("a"), r.join("d1/b"), r.join("d1/d2/c")]
        );
    }

    #[test]
    fn empty_directory_gives_nothing() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(collect(dir.path()).unwrap(), vec![]);
    }

    #[test]
    fn symlink_to_file_is_not_reported() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        touch(&r.join("real"));
        symlink(r.join("real"), r.join("link")).unwrap();
        assert_eq!(files(r), vec![r.join("real")]);
    }

    #[test]
    fn symlink_to_directory_is_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        touch(&r.join("real_dir/f"));
        symlink(r.join("real_dir"), r.join("link_dir")).unwrap();
        assert_eq!(files(r), vec![r.join("real_dir/f")]);
    }

    #[test]
    fn symlink_loop_terminates() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        touch(&r.join("sub/x"));
        symlink(r, r.join("sub/loop")).unwrap();
        assert_eq!(files(r), vec![r.join("sub/x")]);
    }

    #[test]
    fn missing_root_is_not_found() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            collect(&dir.path().join("missing")).err(),
            Some(FileAccessError::NotFound)
        );
    }

    #[test]
    fn file_as_root_is_not_a_directory() {
        let dir = tempfile::tempdir().unwrap();
        touch(&dir.path().join("f"));
        assert_eq!(
            collect(&dir.path().join("f")).err(),
            Some(FileAccessError::NotADirectory)
        );
    }

    #[test]
    fn symlink_root_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        fs::create_dir(r.join("real")).unwrap();
        symlink(r.join("real"), r.join("link")).unwrap();
        assert_eq!(
            collect(&r.join("link")).err(),
            Some(FileAccessError::SymbolicLink)
        );
    }
}
