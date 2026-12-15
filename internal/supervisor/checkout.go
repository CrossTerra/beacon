package supervisor

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"golang.org/x/sys/unix"
)

var (
	gitBranch   = regexp.MustCompile(`^[\x21-\x7e]{1,255}$`)
	detachedSHA = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)

	ErrNotCheckoutWorktree = errors.New("not a worktree of the configured checkout")
	ErrWorktreeOutsideRoot = errors.New("worktree is not a direct child of its root")
	ErrWorktreeSymlink     = errors.New("worktree or its root is a symlink")
	ErrWorktreeBacklink    = errors.New("worktree gitdir back-link is missing or does not name the worktree")
)

type directoryID struct{ Device, Inode uint64 }

// Worktree evidence travels only in the local bootstrap image, not in approval records.
type worktreeBinding struct {
	Checkout string
	Common   directoryID
}

func readDirectoryID(fd int) (directoryID, error) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return directoryID{}, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return directoryID{}, unix.ENOTDIR
	}
	return directoryID{deviceBits(st), st.Ino}, nil
}

// CommonDirID identifies the .git directory of a configured primary checkout.
func (d *Directory) CommonDirID() (directoryID, error) {
	return directoryIDAt(int(d.file.Fd()), ".git")
}

func directoryIDAt(fd int, path string) (directoryID, error) {
	dir, err := openGitAt(fd, path, unix.O_DIRECTORY)
	if err != nil {
		return directoryID{}, err
	}
	defer dir.Close()
	return readDirectoryID(int(dir.Fd()))
}

func checkoutCommonID(checkout string) (directoryID, error) {
	d, err := PinDirectory(checkout)
	if err != nil {
		return directoryID{}, err
	}
	defer d.Close()
	return d.CommonDirID()
}

// PinWorktree opens only a direct, non-symlink child of the configured root.
// Branch then checks Git metadata on the same held directory before use.
func PinWorktree(checkout, root, name string) (*Directory, error) {
	if !filepath.IsAbs(root) || name == "" || name == "." || name == ".." || strings.ContainsRune(name, '/') {
		return nil, ErrWorktreeOutsideRoot
	}
	r, err := openWorktreeDir(unix.AT_FDCWD, root)
	if err != nil {
		return nil, err
	}
	defer unix.Close(r)
	fd, err := openWorktreeDir(r, name)
	if err != nil {
		return nil, err
	}
	d, err := directoryFromFD(filepath.Join(root, name), fd)
	if err != nil {
		return nil, err
	}
	common, err := checkoutCommonID(checkout)
	if err != nil {
		d.Close()
		return nil, ErrNotCheckoutWorktree
	}
	d.Worktree = &worktreeBinding{Checkout: checkout, Common: common}
	return d, nil
}

func openWorktreeDir(parent int, path string) (int, error) {
	fd, err := unix.Openat(parent, path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
		var st unix.Stat_t
		if unix.Fstatat(parent, path, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && st.Mode&unix.S_IFMT == unix.S_IFLNK {
			return -1, ErrWorktreeSymlink
		}
	}
	return fd, err
}

// MatchesCheckout distinguishes a linked-worktree pin from a primary checkout
// pin, including when both settings designate the same directory.
func (d *Directory) MatchesCheckout(checkout string, worktree bool) bool {
	if worktree {
		return d.Worktree != nil && d.Worktree.Checkout == checkout
	}
	return d.Worktree == nil && d.Path == checkout
}

// Branch reads HEAD relative to the pinned checkout. "none" means there is no
// .git entry, not that HEAD was unreadable. The bootstrap uses the same check.
func (d *Directory) Branch() (string, error) { return d.branch(int(d.file.Fd())) }

func (d *Directory) branch(fd int) (string, error) {
	if d.Worktree == nil {
		return branchAt(fd)
	}
	common, err := checkoutCommonID(d.Worktree.Checkout)
	if err != nil || common != d.Worktree.Common {
		return "", ErrNotCheckoutWorktree
	}
	return worktreeBranchAt(fd, common)
}

func worktreeBranchAt(fd int, common directoryID) (string, error) {
	pointer, err := openGitAt(fd, ".git", 0)
	if err != nil {
		return "", ErrNotCheckoutWorktree
	}
	defer pointer.Close()
	path, ok := strings.CutPrefix(gitPathLine(pointer), "gitdir: ")
	if !ok || path == "" {
		return "", ErrNotCheckoutWorktree
	}
	git, err := openGitAt(fd, path, unix.O_DIRECTORY)
	if err != nil {
		return "", ErrNotCheckoutWorktree
	}
	defer git.Close()
	gitFD := int(git.Fd())
	path = gitPathAt(gitFD, "commondir")
	if path == "" {
		return "", ErrNotCheckoutWorktree
	}
	if id, err := directoryIDAt(gitFD, path); err != nil || id != common {
		return "", ErrNotCheckoutWorktree
	}
	if !backlinkMatches(gitFD, fd, pointer) {
		return "", ErrWorktreeBacklink
	}
	return gitHEAD(gitFD)
}

func backlinkMatches(gitFD, worktreeFD int, pointer *os.File) bool {
	parent, base := filepath.Split(gitPathAt(gitFD, "gitdir"))
	if base != ".git" {
		return false
	}
	if parent == "" {
		parent = "."
	} else if parent != "/" {
		parent = strings.TrimSuffix(parent, "/")
	}
	dir, err := openGitAt(gitFD, parent, unix.O_DIRECTORY)
	if err != nil {
		return false
	}
	defer dir.Close()
	dirFD := int(dir.Fd())
	back, err := readDirectoryID(dirFD)
	held, heldErr := readDirectoryID(worktreeFD)
	if err != nil || heldErr != nil || back != held {
		return false
	}
	entry, err := openGitAt(dirFD, base, 0)
	if err != nil {
		return false
	}
	defer entry.Close()
	a, err := entry.Stat()
	b, pointerErr := pointer.Stat()
	return err == nil && pointerErr == nil && os.SameFile(a, b)
}

func gitPathAt(fd int, name string) string {
	f, err := openGitAt(fd, name, 0)
	if err != nil {
		return ""
	}
	defer f.Close()
	return gitPathLine(f)
}

func branchAt(fd int) (string, error) {
	git, err := openGitAt(fd, ".git", 0)
	if errors.Is(err, unix.ENOENT) {
		return "none", nil
	}
	if err != nil {
		return "", ErrCheckoutChanged
	}
	defer git.Close()
	info, err := git.Stat()
	if err != nil {
		return "", ErrCheckoutChanged
	}
	if !info.IsDir() {
		line := gitLine(git)
		path, found := strings.CutPrefix(line, "gitdir: ")
		path = strings.TrimSpace(path)
		if !found || path == "" {
			return "", ErrCheckoutChanged
		}
		// Git worktrees use either an absolute or checkout-relative pointer.
		git, err = openGitAt(fd, path, unix.O_DIRECTORY)
		if err != nil {
			return "", ErrCheckoutChanged
		}
		defer git.Close()
	}
	return gitHEAD(int(git.Fd()))
}

func gitHEAD(fd int) (string, error) {
	head, err := openGitAt(fd, "HEAD", 0)
	if err != nil {
		return "", ErrCheckoutChanged
	}
	defer head.Close()
	line := gitLine(head)
	if name, ok := strings.CutPrefix(line, "ref: refs/heads/"); ok && gitBranch.MatchString(name) {
		return name, nil
	}
	if detachedSHA.MatchString(line) {
		return "detached:" + line, nil
	}
	return "", ErrCheckoutChanged
}

func openGitAt(dir int, path string, extra int) (*os.File, error) {
	fd, err := unix.Openat(dir, path, extra|unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "checkout metadata"), nil
}

func gitLine(f *os.File) string { return strings.TrimSpace(readGitLine(f)) }

func gitPathLine(f *os.File) string {
	// Do not trim spaces or clean relative paths: that could verify a different
	// path than the one recorded in the worktree metadata.
	line := strings.TrimRight(readGitLine(f), "\r\n")
	if strings.ContainsAny(line, "\r\n\x00") {
		return ""
	}
	return line
}

func readGitLine(f *os.File) string {
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return ""
	}
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(b) > 4096 {
		return ""
	}
	return string(b)
}

// BranchCommit reads the commit a local branch names from its loose ref, or else packed-refs,
// in the pinned checkout's common Git directory. It runs no Git. ok is false when neither has
// the branch; a ref that is not a plain commit SHA is an error.
func (d *Directory) BranchCommit(name string) (sha string, ok bool, err error) {
	if !gitBranch.MatchString(name) || strings.Contains(name, "..") || strings.HasPrefix(name, "/") {
		return "", false, ErrCheckoutChanged
	}
	if _, err := d.Branch(); err != nil {
		return "", false, err
	}
	common, err := d.commonGit()
	if err != nil {
		return "", false, ErrCheckoutChanged
	}
	defer common.Close()
	ref := "refs/heads/" + name
	if f, err := openGitAt(int(common.Fd()), ref, 0); err == nil {
		line := gitLine(f)
		f.Close()
		if detachedSHA.MatchString(line) {
			return line, true, nil
		}
		return "", false, ErrCheckoutChanged
	} else if !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ENOTDIR) {
		return "", false, ErrCheckoutChanged
	}
	packed, err := openGitAt(int(common.Fd()), "packed-refs", 0)
	if errors.Is(err, unix.ENOENT) {
		return "", false, nil
	}
	if err != nil {
		return "", false, ErrCheckoutChanged
	}
	defer packed.Close()
	if info, err := packed.Stat(); err != nil || !info.Mode().IsRegular() {
		return "", false, ErrCheckoutChanged
	}
	b, err := io.ReadAll(io.LimitReader(packed, 64<<20+1))
	if err != nil || len(b) > 64<<20 {
		return "", false, ErrCheckoutChanged
	}
	for line := range strings.Lines(string(b)) {
		if commit, named, found := strings.Cut(strings.TrimRight(line, "\r\n"), " "); found && named == ref {
			if detachedSHA.MatchString(commit) {
				return commit, true, nil
			}
			return "", false, ErrCheckoutChanged
		}
	}
	return "", false, nil
}

// commonGit opens the common Git directory: the primary checkout's .git, or the one a linked
// worktree's commondir names, which must still be the configured checkout's.
func (d *Directory) commonGit() (*os.File, error) {
	fd := int(d.file.Fd())
	if d.Worktree == nil {
		return openGitAt(fd, ".git", unix.O_DIRECTORY)
	}
	pointer, err := openGitAt(fd, ".git", 0)
	if err != nil {
		return nil, err
	}
	defer pointer.Close()
	path, ok := strings.CutPrefix(gitPathLine(pointer), "gitdir: ")
	if !ok || path == "" {
		return nil, ErrNotCheckoutWorktree
	}
	git, err := openGitAt(fd, path, unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	defer git.Close()
	common := gitPathAt(int(git.Fd()), "commondir")
	if common == "" {
		return nil, ErrNotCheckoutWorktree
	}
	dir, err := openGitAt(int(git.Fd()), common, unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	if id, err := readDirectoryID(int(dir.Fd())); err != nil || id != d.Worktree.Common {
		dir.Close()
		return nil, ErrNotCheckoutWorktree
	}
	return dir, nil
}

// ReserveWorktree creates the directory name directly under root, exclusively, and pins it, so
// a later `git worktree add` into it can be checked to have used this directory and no other.
// Neither the root nor the new directory may be a symlink, and root must be its own real path.
func ReserveWorktree(root, name string) (*Directory, error) {
	if !filepath.IsAbs(root) || name == "" || name == "." || name == ".." || strings.ContainsRune(name, '/') {
		return nil, ErrWorktreeOutsideRoot
	}
	if real, err := filepath.EvalSymlinks(root); err != nil || real != root {
		return nil, ErrWorktreeSymlink
	}
	r, err := openWorktreeDir(unix.AT_FDCWD, root)
	if err != nil {
		return nil, err
	}
	defer unix.Close(r)
	if err := unix.Mkdirat(r, name, 0o700); err != nil {
		return nil, err
	}
	fd, err := openWorktreeDir(r, name)
	if err != nil {
		return nil, err
	}
	return directoryFromFD(filepath.Join(root, name), fd)
}
