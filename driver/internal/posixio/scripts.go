package posixio

// FileTransferDispatch dispatches container-side file/archive operations to
// python3 when available (using dir_fd + O_NOFOLLOW syscalls) and falls back to
// a strict POSIX /bin/sh helper for minimal images (e.g. alpine:3.24).
const FileTransferDispatch = `py=$1; shs=$2; shift 2
if command -v python3 >/dev/null 2>&1; then
  exec python3 -c "$py" "$@"
fi
exec /bin/sh -c "$shs" -- "$@"`

// --- Container-side Python3 helpers (dir_fd + O_NOFOLLOW) ---

const PyCommonHeader = `import errno, os, secrets, stat, sys

def fail_code(code):
    sys.stderr.write("SBXERR:" + code + "\n")
    sys.stderr.flush()
    sys.exit(2)

def fail_os(e):
    en = getattr(e, "errno", 0)
    if en == errno.ENOENT:
        fail_code("ENOENT")
    if en == errno.EISDIR:
        fail_code("EISDIR")
    if en == errno.ELOOP:
        fail_code("ELOOP")
    if en in (errno.EACCES, errno.EPERM, errno.EROFS):
        fail_code("EACCES")
    if en in (errno.EFBIG, errno.ENOSPC):
        fail_code("EFBIG")
    if en in (errno.ENOTDIR, errno.EINVAL):
        fail_code("EINVAL")
    if en in (errno.EEXIST, errno.ENOTEMPTY):
        fail_code("EARC")
    fail_code("EIO")

def open_dir_nofollow(path, create_missing=False):
    parts = [p for p in path.split("/") if p]
    dfd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for i, comp in enumerate(parts):
            try:
                st = os.lstat(comp, dir_fd=dfd)
            except FileNotFoundError:
                if create_missing and i >= 2:
                    try:
                        os.mkdir(comp, 0o755, dir_fd=dfd)
                    except FileExistsError:
                        pass
                    st = os.lstat(comp, dir_fd=dfd)
                else:
                    fail_code("ENOENT")
            if stat.S_ISLNK(st.st_mode):
                fail_code("ELOOP")
            if not stat.S_ISDIR(st.st_mode):
                fail_code("ENOTDIR")
            nd = os.open(comp, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dfd)
            os.close(dfd)
            dfd = nd
        return dfd
    except OSError as e:
        try:
            os.close(dfd)
        except OSError:
            pass
        fail_os(e)

def open_parent_nofollow(path, create_missing=False):
    parts = [p for p in path.split("/") if p]
    if len(parts) < 3:
        fail_code("EINVAL")
    parent = "/" + "/".join(parts[:-1])
    return open_dir_nofollow(parent, create_missing=create_missing), parts[-1]
`

const PyReadFileScript = PyCommonHeader + `
path = sys.argv[1]
max_bytes = int(sys.argv[2])
dfd, leaf = open_parent_nofollow(path, create_missing=False)
fd = -1
try:
    st = os.lstat(leaf, dir_fd=dfd)
    if stat.S_ISLNK(st.st_mode):
        fail_code("ELOOP")
    if stat.S_ISDIR(st.st_mode):
        fail_code("EISDIR")
    if not stat.S_ISREG(st.st_mode):
        fail_code("EINVAL")
    if st.st_size > max_bytes:
        fail_code("EFBIG")
    fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dfd)
    fst = os.fstat(fd)
    if not stat.S_ISREG(fst.st_mode):
        fail_code("EINVAL")
    if fst.st_size > max_bytes:
        fail_code("EFBIG")
    total = 0
    out = sys.stdout.buffer
    while True:
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            fail_code("EFBIG")
        out.write(chunk)
    out.flush()
except OSError as e:
    fail_os(e)
finally:
    if fd >= 0:
        try:
            os.close(fd)
        except OSError:
            pass
    try:
        os.close(dfd)
    except OSError:
        pass
`

const PyWriteFileScript = PyCommonHeader + `
path = sys.argv[1]
append = sys.argv[2] == "1"
mode = int(sys.argv[3], 8) & 0o777
expected = int(sys.argv[4])
dfd, leaf = open_parent_nofollow(path, create_missing=True)
fd = -1
tmp = None
try:
    try:
        st = os.lstat(leaf, dir_fd=dfd)
        if stat.S_ISLNK(st.st_mode):
            fail_code("ELOOP")
        if stat.S_ISDIR(st.st_mode):
            fail_code("EISDIR")
        if not stat.S_ISREG(st.st_mode):
            fail_code("EINVAL")
    except FileNotFoundError:
        pass
    inp = sys.stdin.buffer
    if append:
        fd = os.open(leaf, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, mode, dir_fd=dfd)
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            fail_code("EINVAL")
        total = 0
        while True:
            chunk = inp.read(65536)
            if not chunk:
                break
            view = memoryview(chunk)
            while view:
                w = os.write(fd, view)
                view = view[w:]
            total += len(chunk)
        if expected >= 0 and total != expected:
            fail_code("EIO")
        try:
            os.fsync(fd)
        except OSError:
            pass
    else:
        tmp = ".sbxtmp." + secrets.token_hex(8)
        fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, mode, dir_fd=dfd)
        total = 0
        while True:
            chunk = inp.read(65536)
            if not chunk:
                break
            view = memoryview(chunk)
            while view:
                w = os.write(fd, view)
                view = view[w:]
            total += len(chunk)
        if expected >= 0 and total != expected:
            fail_code("EIO")
        os.fchmod(fd, mode)
        try:
            os.fsync(fd)
        except OSError:
            pass
        os.close(fd)
        fd = -1
        os.replace(tmp, leaf, src_dir_fd=dfd, dst_dir_fd=dfd)
        tmp = None
except OSError as e:
    fail_os(e)
finally:
    if fd >= 0:
        try:
            os.close(fd)
        except OSError:
            pass
    if tmp is not None:
        try:
            os.unlink(tmp, dir_fd=dfd)
        except OSError:
            pass
    try:
        os.close(dfd)
    except OSError:
        pass
`

const PyDeleteFileScript = PyCommonHeader + `
path = sys.argv[1]
ignore_missing = sys.argv[2] == "1"
parts = [p for p in path.split("/") if p]
if len(parts) < 3:
    fail_code("EINVAL")
dfd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
try:
    for comp in parts[:-1]:
        try:
            st = os.lstat(comp, dir_fd=dfd)
        except FileNotFoundError:
            if ignore_missing:
                sys.stdout.write("DELETED:0\n")
                sys.exit(0)
            fail_code("ENOENT")
        if stat.S_ISLNK(st.st_mode):
            fail_code("ELOOP")
        if not stat.S_ISDIR(st.st_mode):
            fail_code("ENOTDIR")
        nd = os.open(comp, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dfd)
        os.close(dfd)
        dfd = nd
    leaf = parts[-1]
    try:
        st = os.lstat(leaf, dir_fd=dfd)
    except FileNotFoundError:
        if ignore_missing:
            sys.stdout.write("DELETED:0\n")
            sys.exit(0)
        fail_code("ENOENT")
    if stat.S_ISLNK(st.st_mode):
        fail_code("ELOOP")
    if stat.S_ISDIR(st.st_mode):
        fail_code("EISDIR")
    if not stat.S_ISREG(st.st_mode):
        fail_code("EINVAL")
    os.unlink(leaf, dir_fd=dfd)
    sys.stdout.write("DELETED:1\n")
except OSError as e:
    fail_os(e)
finally:
    try:
        os.close(dfd)
    except OSError:
        pass
`

const PyExtractArchiveScript = PyCommonHeader + `
import tarfile

def chmod_tree_writable(parent_fd, name):
    st = os.lstat(name, dir_fd=parent_fd)
    if stat.S_ISLNK(st.st_mode):
        fail_code("ELOOP")
    if stat.S_ISDIR(st.st_mode):
        try:
            os.chmod(name, (st.st_mode & 0o777) | 0o700, dir_fd=parent_fd)
        except OSError:
            pass
        cfd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
        try:
            for child in os.listdir(cfd):
                chmod_tree_writable(cfd, child)
        finally:
            os.close(cfd)
    elif stat.S_ISREG(st.st_mode):
        try:
            os.chmod(name, (st.st_mode & 0o777) | 0o600, dir_fd=parent_fd)
        except OSError:
            pass

def chmod_children_readonly(dir_fd):
    for child in os.listdir(dir_fd):
        st = os.lstat(child, dir_fd=dir_fd)
        if stat.S_ISLNK(st.st_mode):
            continue
        if stat.S_ISDIR(st.st_mode):
            cfd = os.open(child, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)
            try:
                chmod_children_readonly(cfd)
            finally:
                os.close(cfd)
            os.chmod(child, 0o555, dir_fd=dir_fd)
        elif stat.S_ISREG(st.st_mode):
            os.chmod(child, 0o444, dir_fd=dir_fd)

def rmtree_nofollow(parent_fd, name):
    try:
        st = os.lstat(name, dir_fd=parent_fd)
    except FileNotFoundError:
        return
    if stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode):
        try:
            os.chmod(name, 0o700, dir_fd=parent_fd)
        except OSError:
            pass
        cfd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
        try:
            for child in os.listdir(cfd):
                rmtree_nofollow(cfd, child)
        finally:
            os.close(cfd)
        os.rmdir(name, dir_fd=parent_fd)
    else:
        os.unlink(name, dir_fd=parent_fd)

def merge_dir(src_fd, dst_fd, read_only):
    for name in os.listdir(src_fd):
        sst = os.lstat(name, dir_fd=src_fd)
        if stat.S_ISLNK(sst.st_mode):
            fail_code("ELOOP")
        if stat.S_ISDIR(sst.st_mode):
            try:
                dst_st = os.lstat(name, dir_fd=dst_fd)
            except FileNotFoundError:
                if read_only:
                    sfd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=src_fd)
                    try:
                        chmod_children_readonly(sfd)
                    finally:
                        os.close(sfd)
                os.rename(name, name, src_dir_fd=src_fd, dst_dir_fd=dst_fd)
                if read_only:
                    os.chmod(name, 0o555, dir_fd=dst_fd)
                continue
            if stat.S_ISLNK(dst_st.st_mode):
                fail_code("ELOOP")
            if not stat.S_ISDIR(dst_st.st_mode):
                fail_code("ENOTDIR")
            if read_only:
                try:
                    os.chmod(name, (dst_st.st_mode & 0o777) | 0o700, dir_fd=dst_fd)
                except OSError:
                    pass
            sfd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=src_fd)
            dfd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dst_fd)
            try:
                merge_dir(sfd, dfd, read_only)
            finally:
                os.close(sfd)
                os.close(dfd)
            if read_only:
                os.chmod(name, 0o555, dir_fd=dst_fd)
        elif stat.S_ISREG(sst.st_mode):
            try:
                dst_st = os.lstat(name, dir_fd=dst_fd)
                if stat.S_ISLNK(dst_st.st_mode):
                    fail_code("ELOOP")
                if stat.S_ISDIR(dst_st.st_mode):
                    fail_code("EISDIR")
            except FileNotFoundError:
                pass
            if read_only:
                os.chmod(name, 0o444, dir_fd=src_fd)
            os.replace(name, name, src_dir_fd=src_fd, dst_dir_fd=dst_fd)

dest = sys.argv[1]
replace_csv = sys.argv[2]
read_only = sys.argv[3] == "1"
replace_list = [c for c in replace_csv.split(",") if c] if replace_csv else []

dest_fd = open_dir_nofollow(dest, create_missing=True)
stage_name = ".sbxstage." + secrets.token_hex(8)
old_name = None
stage_fd = -1
try:
    os.mkdir(stage_name, 0o700, dir_fd=dest_fd)
    stage_fd = os.open(stage_name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dest_fd)
    for cat in replace_list:
        try:
            st = os.lstat(cat, dir_fd=dest_fd)
            if stat.S_ISLNK(st.st_mode):
                fail_code("ELOOP")
        except FileNotFoundError:
            pass
        os.mkdir(cat, 0o755, dir_fd=stage_fd)

    files_extracted = 0
    bytes_extracted = 0
    try:
        tf = tarfile.open(fileobj=sys.stdin.buffer, mode="r|")
    except Exception:
        fail_code("EARC")
    for m in tf:
        raw = m.name
        while raw.startswith("./"):
            raw = raw[2:]
        raw = raw.rstrip("/")
        if not raw or raw == ".":
            continue
        if raw.startswith("/") or ".." in raw.split("/"):
            fail_code("EARC")
        segs = [s for s in raw.split("/") if s]
        if not segs:
            continue
        if not (m.isreg() or m.isdir()):
            fail_code("EARC")
        cur_fd = os.dup(stage_fd)
        try:
            for comp in segs[:-1]:
                try:
                    st = os.lstat(comp, dir_fd=cur_fd)
                except FileNotFoundError:
                    os.mkdir(comp, 0o755, dir_fd=cur_fd)
                    st = os.lstat(comp, dir_fd=cur_fd)
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                    fail_code("EARC")
                nd = os.open(comp, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur_fd)
                os.close(cur_fd)
                cur_fd = nd
            leaf = segs[-1]
            if m.isdir():
                try:
                    st = os.lstat(leaf, dir_fd=cur_fd)
                    if not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode):
                        fail_code("EARC")
                except FileNotFoundError:
                    dmode = ((m.mode & 0o777) or 0o755) | 0o700
                    os.mkdir(leaf, dmode, dir_fd=cur_fd)
            else:
                fmode = (m.mode & 0o777) or 0o644
                ffd = os.open(leaf, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, fmode, dir_fd=cur_fd)
                try:
                    src_f = tf.extractfile(m)
                    if src_f is not None:
                        while True:
                            buf = src_f.read(65536)
                            if not buf:
                                break
                            view = memoryview(buf)
                            while view:
                                w = os.write(ffd, view)
                                view = view[w:]
                            bytes_extracted += len(buf)
                    os.fchmod(ffd, fmode)
                finally:
                    os.close(ffd)
                files_extracted += 1
        finally:
            os.close(cur_fd)
    tf.close()

    if replace_list:
        old_name = ".sbxold." + secrets.token_hex(8)
        os.mkdir(old_name, 0o700, dir_fd=dest_fd)
        old_fd = os.open(old_name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dest_fd)
        try:
            for cat in replace_list:
                if read_only:
                    cfd = os.open(cat, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=stage_fd)
                    try:
                        chmod_children_readonly(cfd)
                    finally:
                        os.close(cfd)
                try:
                    est = os.lstat(cat, dir_fd=dest_fd)
                    if stat.S_ISLNK(est.st_mode):
                        fail_code("ELOOP")
                    if stat.S_ISDIR(est.st_mode):
                        chmod_tree_writable(dest_fd, cat)
                    os.rename(cat, cat, src_dir_fd=dest_fd, dst_dir_fd=old_fd)
                except FileNotFoundError:
                    pass
                os.rename(cat, cat, src_dir_fd=stage_fd, dst_dir_fd=dest_fd)
                if read_only:
                    os.chmod(cat, 0o555, dir_fd=dest_fd)
        finally:
            os.close(old_fd)
        rmtree_nofollow(dest_fd, old_name)
        old_name = None
        if os.listdir(stage_fd):
            merge_dir(stage_fd, dest_fd, read_only)
    else:
        merge_dir(stage_fd, dest_fd, read_only)

    sys.stdout.write("EXTRACTED:%d:%d\n" % (files_extracted, bytes_extracted))
except OSError as e:
    fail_os(e)
finally:
    if stage_fd >= 0:
        try:
            os.close(stage_fd)
        except OSError:
            pass
    try:
        rmtree_nofollow(dest_fd, stage_name)
    except OSError:
        pass
    if old_name is not None:
        try:
            rmtree_nofollow(dest_fd, old_name)
        except OSError:
            pass
    try:
        os.close(dest_fd)
    except OSError:
        pass
`

const PyPackArchiveScript = PyCommonHeader + `
import io, tarfile

path = sys.argv[1]
max_bytes = int(sys.argv[2])
max_files = int(sys.argv[3])
parts = [p for p in path.split("/") if p]
if len(parts) < 2:
    fail_code("EINVAL")
parent = "/" + "/".join(parts[:-1])
leaf = parts[-1]
pfd = open_dir_nofollow(parent, create_missing=False)
try:
    st = os.lstat(leaf, dir_fd=pfd)
    if stat.S_ISLNK(st.st_mode):
        fail_code("ELOOP")
    tf = tarfile.open(fileobj=sys.stdout.buffer, mode="w|", format=tarfile.PAX_FORMAT)
    files_packed = 0
    bytes_packed = 0

    def add_reg_file(dir_fd, name, arcname):
        global files_packed, bytes_packed
        files_packed += 1
        if files_packed > max_files:
            fail_code("EFBIG")
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dir_fd)
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                return
            if bytes_packed + fst.st_size > max_bytes:
                fail_code("EFBIG")
            ti = tarfile.TarInfo(name=arcname)
            ti.type = tarfile.REGTYPE
            ti.size = fst.st_size
            ti.mode = fst.st_mode & 0o777
            ti.mtime = int(fst.st_mtime)
            ti.uid = 0
            ti.gid = 0
            ti.uname = ""
            ti.gname = ""
            with os.fdopen(fd, "rb", closefd=False) as fobj:
                tf.addfile(ti, fobj)
            bytes_packed += fst.st_size
        finally:
            os.close(fd)

    if stat.S_ISREG(st.st_mode):
        add_reg_file(pfd, leaf, leaf)
    elif stat.S_ISDIR(st.st_mode):
        rfd = os.open(leaf, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=pfd)
        def walk_dir(cur_fd, prefix):
            for name in sorted(os.listdir(cur_fd)):
                if name.startswith(".sbxstage.") or name.startswith(".sbxold.") or name.startswith(".sbxtmp."):
                    continue
                cst = os.lstat(name, dir_fd=cur_fd)
                if stat.S_ISLNK(cst.st_mode):
                    continue
                rel = name if not prefix else prefix + "/" + name
                if stat.S_ISDIR(cst.st_mode):
                    ti = tarfile.TarInfo(name=rel)
                    ti.type = tarfile.DIRTYPE
                    ti.mode = cst.st_mode & 0o777
                    ti.mtime = int(cst.st_mtime)
                    ti.uid = 0
                    ti.gid = 0
                    ti.uname = ""
                    ti.gname = ""
                    tf.addfile(ti)
                    sfd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur_fd)
                    try:
                        walk_dir(sfd, rel)
                    finally:
                        os.close(sfd)
                elif stat.S_ISREG(cst.st_mode):
                    add_reg_file(cur_fd, name, rel)
        try:
            walk_dir(rfd, "")
        finally:
            os.close(rfd)
    else:
        fail_code("EINVAL")
    tf.close()
    sys.stdout.buffer.flush()
except OSError as e:
    fail_os(e)
finally:
    try:
        os.close(pfd)
    except OSError:
        pass
`

// --- POSIX sh fallbacks for minimal images without python3 (e.g. alpine:3.24) ---

const ShCommonHeader = `set -euf
fail() { printf 'SBXERR:%s\n' "$1" >&2; exit 2; }
check_no_symlinks() {
  _cnl_rem=${1#/}
  _cnl_cur=""
  while [ -n "$_cnl_rem" ]; do
    case "$_cnl_rem" in
      */*)
        _cnl_seg=${_cnl_rem%%/*}
        _cnl_rem=${_cnl_rem#*/}
        ;;
      *)
        _cnl_seg=$_cnl_rem
        _cnl_rem=""
        ;;
    esac
    [ -z "$_cnl_seg" ] && continue
    _cnl_cur="$_cnl_cur/$_cnl_seg"
    if [ -L "$_cnl_cur" ]; then
      fail ELOOP
    fi
  done
}
`

const ShReadFileScript = ShCommonHeader + `
p=$1; max_bytes=$2
check_no_symlinks "$p"
[ -e "$p" ] || fail ENOENT
[ -d "$p" ] && fail EISDIR
[ -f "$p" ] || fail EINVAL
[ -r "$p" ] || fail EACCES
sz=$(wc -c < "$p" | tr -d ' \t\r\n')
[ "$sz" -le "$max_bytes" ] || fail EFBIG
exec cat -- "$p"
`

const ShWriteFileScript = ShCommonHeader + `
p=$1; append=$2; mode=$3; expected=$4
parent=$(dirname -- "$p")
check_no_symlinks "$parent"
if [ ! -e "$parent" ]; then
  mkdir -p -- "$parent" 2>/dev/null || fail EACCES
fi
[ -d "$parent" ] || fail EINVAL
check_no_symlinks "$p"
[ -d "$p" ] && fail EISDIR
if [ "$append" = "1" ]; then
  [ ! -e "$p" ] || [ -f "$p" ] || fail EINVAL
  tmp=$(mktemp "$parent/.sbxtmp.XXXXXX" 2>/dev/null) || fail EACCES
  trap 'if [ -n "${tmp:-}" ]; then rm -f -- "$tmp" 2>/dev/null || true; fi' EXIT
  cat > "$tmp" 2>/dev/null || fail EACCES
  sz=$(wc -c < "$tmp" | tr -d ' \t\r\n')
  if [ "$expected" -ge 0 ] && [ "$sz" -ne "$expected" ]; then
    fail EIO
  fi
  if [ ! -e "$p" ]; then
    chmod "$mode" "$tmp" 2>/dev/null || true
    mv -f -- "$tmp" "$p" 2>/dev/null || fail EACCES
    tmp=""
  else
    cat -- "$tmp" >> "$p" 2>/dev/null || fail EACCES
  fi
else
  tmp=$(mktemp "$parent/.sbxtmp.XXXXXX" 2>/dev/null) || fail EACCES
  trap 'if [ -n "${tmp:-}" ]; then rm -f -- "$tmp" 2>/dev/null || true; fi' EXIT
  cat > "$tmp" 2>/dev/null || fail EACCES
  sz=$(wc -c < "$tmp" | tr -d ' \t\r\n')
  if [ "$expected" -ge 0 ] && [ "$sz" -ne "$expected" ]; then
    fail EIO
  fi
  chmod "$mode" "$tmp" 2>/dev/null || true
  mv -f -- "$tmp" "$p" 2>/dev/null || fail EACCES
  tmp=""
fi
`

const ShDeleteFileScript = ShCommonHeader + `
p=$1; ignore_missing=$2
check_no_symlinks "$p"
if [ ! -e "$p" ]; then
  if [ "$ignore_missing" = "1" ]; then
    printf 'DELETED:0\n'
    exit 0
  fi
  fail ENOENT
fi
[ -d "$p" ] && fail EISDIR
[ -f "$p" ] || fail EINVAL
rm -- "$p" 2>/dev/null || fail EACCES
printf 'DELETED:1\n'
`

const ShExtractArchiveScript = ShCommonHeader + `
dest=$1; replace_csv=$2; read_only=$3
check_no_symlinks "$dest"
if [ ! -e "$dest" ]; then
  mkdir -p -- "$dest" 2>/dev/null || fail EACCES
fi
[ -d "$dest" ] || fail EINVAL
stage=""
old=""
lst=""
dlst=""
flst=""
cleanup() {
  if [ -n "$stage" ]; then
    chmod -R u+w "$stage" 2>/dev/null || true
    rm -rf -- "$stage" 2>/dev/null || true
  fi
  if [ -n "$old" ]; then
    chmod -R u+w "$old" 2>/dev/null || true
    rm -rf -- "$old" 2>/dev/null || true
  fi
  [ -n "$lst" ] && rm -f -- "$lst" 2>/dev/null || true
  [ -n "$dlst" ] && rm -f -- "$dlst" 2>/dev/null || true
  [ -n "$flst" ] && rm -f -- "$flst" 2>/dev/null || true
}
trap cleanup EXIT
stage=$(mktemp -d "$dest/.sbxstage.XXXXXX" 2>/dev/null) || fail EACCES
if [ -n "$replace_csv" ]; then
  _rem=$replace_csv
  while [ -n "$_rem" ]; do
    case "$_rem" in
      *,*) cat=${_rem%%,*}; _rem=${_rem#*,} ;;
      *) cat=$_rem; _rem="" ;;
    esac
    [ -z "$cat" ] && continue
    [ -L "$dest/$cat" ] && fail ELOOP
    mkdir -p -- "$stage/$cat"
  done
fi
tar -xf - -C "$stage" 2>/dev/null || fail EARC
find "$stage" -type d -exec chmod u+wx {} + 2>/dev/null || true
if [ -n "$replace_csv" ]; then
  old=$(mktemp -d "$dest/.sbxold.XXXXXX" 2>/dev/null) || fail EACCES
  _rem=$replace_csv
  while [ -n "$_rem" ]; do
    case "$_rem" in
      *,*) cat=${_rem%%,*}; _rem=${_rem#*,} ;;
      *) cat=$_rem; _rem="" ;;
    esac
    [ -z "$cat" ] && continue
    [ -L "$dest/$cat" ] && fail ELOOP
    if [ -e "$dest/$cat" ]; then
      chmod -R u+w "$dest/$cat" 2>/dev/null || true
      mv -- "$dest/$cat" "$old/$cat" 2>/dev/null || fail EACCES
    fi
    mv -- "$stage/$cat" "$dest/$cat" 2>/dev/null || fail EACCES
    if [ "$read_only" = "1" ]; then
      find "$dest/$cat" -type f -exec chmod 0444 {} + 2>/dev/null || true
      find "$dest/$cat" -depth -type d -exec chmod 0555 {} + 2>/dev/null || true
    fi
  done
fi
lst=$(mktemp "/tmp/.sbxextall.XXXXXX" 2>/dev/null) || fail EACCES
(cd -- "$stage" && find . -mindepth 1 | sort) > "$lst"
if [ -s "$lst" ]; then
  # Phase A: verify every nested target path for symlinks and type conflicts before mutating $dest.
  while IFS= read -r entry; do
    [ -z "$entry" ] && continue
    rel=${entry#./}
    dst="$dest/$rel"
    check_no_symlinks "$dst"
    if [ -d "$stage/$rel" ]; then
      if [ -e "$dst" ] && [ ! -d "$dst" ]; then
        fail EARC
      fi
    else
      if [ -d "$dst" ]; then
        fail EISDIR
      fi
    fi
  done < "$lst"

  # Phase B: create directories depth-first, then move regular files atomically.
  dlst=$(mktemp "/tmp/.sbxextdir.XXXXXX" 2>/dev/null) || fail EACCES
  flst=$(mktemp "/tmp/.sbxextfil.XXXXXX" 2>/dev/null) || fail EACCES
  (cd -- "$stage" && find . -mindepth 1 -type d | sort) > "$dlst"
  (cd -- "$stage" && find . -mindepth 1 -type f | sort) > "$flst"

  while IFS= read -r entry; do
    [ -z "$entry" ] && continue
    rel=${entry#./}
    dst="$dest/$rel"
    pdir=$(dirname -- "$dst")
    chmod u+w -- "$pdir" 2>/dev/null || true
    if [ ! -d "$dst" ]; then
      mkdir -- "$dst" 2>/dev/null || fail EACCES
    else
      chmod u+w -- "$dst" 2>/dev/null || true
    fi
  done < "$dlst"

  while IFS= read -r entry; do
    [ -z "$entry" ] && continue
    rel=${entry#./}
    dst="$dest/$rel"
    pdir=$(dirname -- "$dst")
    chmod u+w -- "$pdir" 2>/dev/null || true
    if [ -e "$dst" ]; then
      chmod u+w -- "$dst" 2>/dev/null || true
    fi
    mv -f -- "$stage/$rel" "$dst" 2>/dev/null || fail EACCES
    if [ "$read_only" = "1" ]; then
      chmod 0444 -- "$dst" 2>/dev/null || true
    fi
  done < "$flst"

  if [ "$read_only" = "1" ] && [ -s "$dlst" ]; then
    sort -r "$dlst" | while IFS= read -r entry; do
      [ -z "$entry" ] && continue
      rel=${entry#./}
      chmod 0555 -- "$dest/$rel" 2>/dev/null || true
    done
  fi
fi
`

const ShPackArchiveScript = ShCommonHeader + `
p=$1; max_bytes=$2; max_files=$3
check_no_symlinks "$p"
[ -e "$p" ] || fail ENOENT
if [ -f "$p" ]; then
  sz=$(wc -c < "$p" | tr -d ' \t\r\n')
  [ "$sz" -le "$max_bytes" ] || fail EFBIG
  COPYFILE_DISABLE=1 exec tar -cf - -C "$(dirname -- "$p")" "$(basename -- "$p")"
fi
[ -d "$p" ] || fail EINVAL
cd -- "$p"
count=0
total=0
raw_list=$(mktemp "/tmp/.sbxpackraw.XXXXXX" 2>/dev/null) || fail EACCES
list_file=$(mktemp "/tmp/.sbxpack.XXXXXX" 2>/dev/null) || fail EACCES
trap 'rm -f -- "$raw_list" "$list_file" 2>/dev/null || true' EXIT
find . -mindepth 1 \( -name '.sbxstage.*' -o -name '.sbxold.*' -o -name '.sbxtmp.*' \) -prune -o -type f -print | sort > "$raw_list"
: > "$list_file"
while IFS= read -r f; do
  [ -z "$f" ] && continue
  rel=${f#./}
  [ -L "$rel" ] && continue
  count=$((count + 1))
  [ "$count" -le "$max_files" ] || fail EFBIG
  sz=$(wc -c < "$rel" | tr -d ' \t\r\n')
  total=$((total + sz))
  [ "$total" -le "$max_bytes" ] || fail EFBIG
  printf '%s\n' "$rel" >> "$list_file"
done < "$raw_list"
if [ ! -s "$list_file" ]; then
  COPYFILE_DISABLE=1 exec tar -cf - -T /dev/null
fi
COPYFILE_DISABLE=1 exec tar -cf - -T "$list_file"
`
