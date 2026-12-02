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
