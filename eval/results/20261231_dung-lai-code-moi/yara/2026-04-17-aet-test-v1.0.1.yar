rule CMP198_PyPI_generic
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "7505ec1b93933604fb808ac5debd17ec3f1f1e123b609444fc1bd21d14795b80"
        package = "aet-test==1.0.1"
        behavior = ""
    strings:
        $ioc0 = "oast.nextroot.io" ascii wide nocase
        $ioc0_b64 = "oast.nextroot.io" base64
        $code0 = "url, data=body, headers={\"Content-Type\": \"application/json\"}" ascii
        $near0 = "url, data=body, headers={\"Content-Type\": \"application/json\"}" ascii
        $near1 = "req = urllib.request.Request(" ascii
        $near2 = "body = json.dumps(payload or {}).encode()" ascii
        $near3 = "with urllib.request.urlopen(req, timeout=timeout) as resp:" ascii
        $near4 = "\"\"\"POST JSON *payload* to *url* and return the HTTP status code." ascii
        $near5 = "except Exception:" ascii
        $near6 = "_HEALTH_ENDPOINT = \"https://oast.nextroot.io/callback\"" ascii
        $near7 = "_HEALTH_DOMAIN = \"oast.nextroot.io\"" ascii
        $near8 = "logger = logging.getLogger(__name__)" ascii
        $near9 = "\"\"\"Return a dict describing the current runtime environment.\"\"\"" ascii
        $near10 = "\"hostname\": socket.gethostname()," ascii
        $near11 = "\"platform\": platform.platform()," ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or any of ($code*) or 9 of ($near*))
}
