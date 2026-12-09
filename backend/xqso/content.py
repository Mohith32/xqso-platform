"""Content checks that run where the plaintext is (the sender's device agent).

SEC-07 malware scan: every upload is scanned in memory through the Windows
Antimalware Scan Interface (AMSI), which hands the bytes to the installed
antivirus (Microsoft Defender by default). The EICAR test signature is also
matched directly, so the check still works where AMSI is unavailable.
"""

import sys
import threading

SENSITIVE_WORDS = {
    5: ['classified', 'top secret', 'nuclear', 'patient', 'medical', 'diagnosis', 'passport'],
    4: ['confidential', 'salary', 'payroll', 'bank', 'account', 'ssn', 'aadhaar', 'contract'],
    3: ['internal', 'draft', 'roadmap', 'design', 'budget'],
}
EICAR = b'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
MAX_UPLOAD = 256 * 1024 * 1024
SCAN_CHUNK = 16 * 1024 * 1024
OVERLAP = 4096                      # so a signature split across two chunks is still seen
AMSI_DETECTED = 32768


def classify(name, head: bytes):
    """Sensitivity 1-5 from keywords in the name and the first 200 KB."""
    text = (name + ' ' + head[:200_000].decode('utf-8', 'ignore')).lower()
    for level in (5, 4, 3):
        hit = next((w for w in SENSITIVE_WORDS[level] if w in text), None)
        if hit:
            return level, f'found "{hit}"'
    return 2, 'no sensitive markers found'


class _Amsi:
    """Minimal ctypes binding for amsi.dll."""

    def __init__(self):
        import ctypes
        self.ct = ctypes
        dll = ctypes.WinDLL('amsi.dll')
        HR, P = ctypes.c_long, ctypes.c_void_p
        dll.AmsiInitialize.argtypes, dll.AmsiInitialize.restype = [ctypes.c_wchar_p, ctypes.POINTER(P)], HR
        dll.AmsiOpenSession.argtypes, dll.AmsiOpenSession.restype = [P, ctypes.POINTER(P)], HR
        dll.AmsiCloseSession.argtypes, dll.AmsiCloseSession.restype = [P, P], None
        dll.AmsiScanBuffer.argtypes = [P, P, ctypes.c_ulong, ctypes.c_wchar_p, P, ctypes.POINTER(ctypes.c_int)]
        dll.AmsiScanBuffer.restype = HR
        self.dll, self.ctx = dll, P()
        hr = dll.AmsiInitialize('X-QSO', ctypes.byref(self.ctx))
        if hr != 0:
            raise OSError(f'AmsiInitialize failed: {hr:#x}')
        self.lock = threading.Lock()

    def scan(self, data: bytes, name: str) -> int:
        ct = self.ct
        buf = ct.create_string_buffer(data, len(data))
        session, result = ct.c_void_p(), ct.c_int()
        with self.lock:
            self.dll.AmsiOpenSession(self.ctx, ct.byref(session))
            try:
                hr = self.dll.AmsiScanBuffer(self.ctx, buf, len(data), name, session, ct.byref(result))
            finally:
                self.dll.AmsiCloseSession(self.ctx, session)
        if hr != 0:
            raise OSError(f'AmsiScanBuffer failed: {hr:#x}')
        return result.value


_amsi, _amsi_error = None, None


def _engine():
    global _amsi, _amsi_error
    if _amsi is None and _amsi_error is None:
        try:
            if sys.platform != 'win32':
                raise OSError('AMSI exists only on Windows')
            _amsi = _Amsi()
        except OSError as e:
            _amsi_error = str(e)
    return _amsi


def scanner_name():
    return 'Windows AMSI (Microsoft Defender) + EICAR signature' if _engine() else \
        f'EICAR signature only ({_amsi_error})'


def scan_chunks(name, chunks):
    """chunks: iterable of bytes. Raises ValueError on a detection. Returns a summary."""
    amsi = _engine()
    tail, scanned = b'', 0
    for chunk in chunks:
        window = tail + chunk
        if EICAR in window:
            raise ValueError('Upload blocked: the file matches the EICAR malware test signature')
        if amsi:
            r = amsi.scan(window, name)
            if r >= AMSI_DETECTED:
                raise ValueError(f'Upload blocked: the antivirus flagged this file as malware (AMSI result {r})')
            if r >= 16384:
                raise ValueError('Upload blocked by the administrator\'s antivirus policy')
        scanned += len(chunk)
        tail = window[-OVERLAP:]
    return dict(engine=scanner_name(), bytes=scanned)


def scan_file(name, path):
    def read():
        with open(path, 'rb') as f:
            while chunk := f.read(SCAN_CHUNK):
                yield chunk
    return scan_chunks(name, read())


def check_upload(name, data: bytes):
    if len(data) > MAX_UPLOAD:
        raise ValueError(f'File is {len(data) / 1e6:.0f} MB; the limit is {MAX_UPLOAD // 2**20} MB')
    return scan_chunks(name, (data[i:i + SCAN_CHUNK] for i in range(0, max(len(data), 1), SCAN_CHUNK)))
