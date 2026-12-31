rule CMP198_PyPI_dependency_confusion_beacon
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "2f89c36e451282dad162e1c6a3cd9d0eb3eabdf5c68d530022eb754c97bb08f4"
        package = "lightgboost==1.1.4"
        behavior = "dependency_confusion_beacon"
    strings:
        $ioc0 = "35.170.187.220" ascii wide nocase
        $ioc0_b64 = "35.170.187.220" base64
        $near0 = "encoded_params = urlencode(system_info, safe=':/')  # Ensures sp" ascii
        $near1 = "server_url = \"http://35.170.187.220:8080/\"" ascii
        $near2 = "\"currentTime\": current_time" ascii
        $near3 = "\"currentDirectory\": current_dir," ascii
        $near4 = "\"homeDirectory\": home_dir," ascii
        $near5 = "full_url = f\"{server_url}?{encoded_params}\"" ascii
        $near6 = "\"hostname\": hostname," ascii
        $near7 = "\"publicIP\": public_ip," ascii
        $near8 = "req = Request(full_url)" ascii
        $near9 = "response = urlopen(req, timeout=10)" ascii
        $near10 = "if response.getcode() == 200:" ascii
        $near11 = "print(\"[*] System info sent successfully.\")" ascii
        $near12 = "print(f\"[!] Server error: {response.getcode()}\")" ascii
        $near13 = "except URLError as e:" ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or 10 of ($near*))
}
