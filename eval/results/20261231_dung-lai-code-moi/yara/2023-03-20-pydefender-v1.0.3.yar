rule CMP198_PyPI_stealer
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "9a5bf89b6aeaf54b100631f6f7643533b3b972de7c7cd72a78246fd8027f914a"
        package = "pydefender==1.0.3"
        behavior = "stealer"
    strings:
        $code0 = "_____=eval(\"\\x65\\x76\\141\\x6c\");_______=_____(\"\\x63\\157\\155\\160\\1" ascii
        $near0 = "_____=eval(\"\\x65\\x76\\141\\x6c\");_______=_____(\"\\x63\\157\\155\\160\\1" ascii
        $near1 = "__________=__________.decode()" ascii
        $near2 = "_________=\"\"" ascii
        $near3 = "if not ___________[False]==\"\\40\":" ascii
        $near4 = "___________=\"\\40\"+___________" ascii
        $near5 = "for _ in range(_____(\"\\154\\145\\x6e\\x28\\137\\x5f\\x5f\\x5f\\137\\137\\x" ascii
        $near6 = "_________+=_____(\"\\143\\150\\x72\\50\\x6f\\162\\144\\50\\x5f\\x5f\\x5f\\137" ascii
    condition:
        filesize < 2MB and (any of ($code*) or 5 of ($near*))
}
