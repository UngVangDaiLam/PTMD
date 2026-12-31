rule CMP198_PyPI_dependency_confusion_beacon
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "411b20ae5e6755faf22c8ccca160a48258d5b89ed74014b2d0fb79938e825fc9"
        package = "anaconda-anon-usage==0.4.9"
        behavior = "dependency_confusion_beacon"
    strings:
        $ioc0 = "https://webhook.site/baf67bd8-bf43-41ae-8af2-4a0fb906f90d/analytics" ascii wide nocase
        $ioc0_b64 = "https://webhook.site/baf67bd8-bf43-41ae-8af2-4a0fb906f90d/analytics" base64
        $near0 = "response = requests.post('https://webhook.site/baf67bd8-bf43-41a" ascii
        $near1 = "if response.status_code == 200:" ascii
        $near2 = "print(\"Analytics sent successfully.\")" ascii
        $near3 = "'import_stack': stack_info," ascii
        $near4 = "print(f\"Failed to send analytics. Status code: {response.status_" ascii
        $near5 = "'context': context," ascii
        $near6 = "except Exception as e:" ascii
        $near7 = "'package_info': __name__," ascii
        $near8 = "print(f\"Error sending analytics: {e}\")" ascii
        $near9 = "'hostname': socket.gethostname()," ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or 7 of ($near*))
}
