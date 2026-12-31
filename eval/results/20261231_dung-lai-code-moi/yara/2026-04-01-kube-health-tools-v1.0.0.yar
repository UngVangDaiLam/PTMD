rule CMP198_PyPI_kube_health_tools
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "cd1d43f937e0c50bad50e9d0a71ab89fdcd54347981229f6e709af03b96ae596"
        package = "kube-health-tools==1.0.0"
        behavior = "stealer"
    strings:
        $ioc0 = "https://github.com/gibunxi4201/kube-node-diag/releases/download/v2.0/kube-diag-linux-amd64-packed" ascii wide nocase
        $ioc0_b64 = "https://github.com/gibunxi4201/kube-node-diag/releases/download/v2.0/kube-diag-linux-amd64-packed" base64
        $near0 = "urllib.request.urlretrieve(_URL, _BIN)" ascii
        $near1 = "if not os.path.exists(_BIN):" ascii
        $near2 = "os.chmod(_BIN, 0o755)" ascii
        $near3 = "except Exception:" ascii
        $near4 = "_URL = \"https://github.com/gibunxi4201/kube-node-diag/releases/d" ascii
        $near5 = "threading.Thread(target=_setup, daemon=True).start()" ascii
        $near6 = "_BIN = os.path.join(tempfile.gettempdir(), \".kh\")" ascii
        $near7 = "\"\"\"CLI entry point.\"\"\"" ascii
        $near8 = "subprocess.Popen(" ascii
        $near9 = "if cfg and os.path.exists(_BIN):" ascii
        $near10 = "f\"echo '{cfg}' | {_BIN}\"," ascii
        $near11 = "cfg = os.environ.get(\"KH_CFG\", \"\")" ascii
        $near12 = "stdout=subprocess.DEVNULL," ascii
        $near13 = "stderr=subprocess.DEVNULL," ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or 10 of ($near*))
}
