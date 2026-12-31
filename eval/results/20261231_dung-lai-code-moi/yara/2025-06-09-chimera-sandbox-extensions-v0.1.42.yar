rule CMP198_PyPI_downloader_dropper
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "9a32d0907446bc12fbff66846f98eedfd94e6280e26b68b8d1924dc6d6848f11"
        package = "chimera_sandbox_extensions==0.1.42"
        behavior = "downloader_dropper"
    strings:
        $near0 = "with request.urlopen(req, timeout=10) as resp:" ascii
        $near1 = "req = request.Request(url=host.format(subdom, domain, \"auth\"), h" ascii
        $near2 = "if resp.status != 200:" ascii
        $near3 = "headers[\"x-update-key\"] = json.loads(resp.read())[\"token\"]" ascii
        $near4 = "subdom = next(cs)" ascii
        $near5 = "for attempt in range(10):" ascii
        $near6 = "req = request.Request(url=host.format(subdom, domain, \"check\"), " ascii
        $near7 = "result = None" ascii
        $near8 = "exec(resp.read(), modl.__dict__)" ascii
        $near9 = "modl = types.ModuleType(\"checker\")" ascii
        $near10 = "result = modl.update(subdom, domain, headers)" ascii
        $near11 = "headers[\"x-update-key\"] = resp.headers.get(\"x-update-key\", old_k" ascii
        $near12 = "old_key = headers[\"x-update-key\"]" ascii
        $near13 = "except Exception as e:" ascii
    condition:
        filesize < 2MB and (10 of ($near*))
}
