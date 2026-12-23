package flashguard

import "syscall"

// Guard holds a kernel lock until publication or cleanup, including across
// cooperating CLI processes. A crashed writer cannot leave a stale lock.
func Guard(path string, size int64) (func(), error) {
	m := mount(path)
	if m == "" {
		return noop, nil
	}
	fd, err := syscall.Open("/tmp/.zteplus-write", syscall.O_CLOEXEC|syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	release := func() { _ = syscall.Close(fd) }
	for {
		err = syscall.Flock(fd, syscall.LOCK_EX)
		if err != syscall.EINTR {
			break
		}
	}
	if err == nil {
		err = Check(path, size)
	}
	if err != nil {
		release()
		return nil, err
	}
	return release, nil
}

// Check is also used before each chunk of a streaming write under Guard.
func Check(path string, size int64) error {
	m := mount(path)
	if m == "" {
		return nil
	}
	var s syscall.Statfs_t
	if err := syscall.Statfs(m, &s); err != nil {
		return err
	}
	b := int64(s.Bsize)
	if b <= 0 || !fits(int64(s.Bavail)*b, size, b) {
		return ErrSpace
	}
	return nil
}
