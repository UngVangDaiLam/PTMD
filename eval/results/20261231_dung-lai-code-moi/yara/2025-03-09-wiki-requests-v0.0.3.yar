rule CMP198_PyPI_reverse_shell
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "f25b9431d90799bb028d331e4c6bc4dd4d3b8ee87f079aa6398dda3e29b9dabd"
        package = "Wiki_requests==0.0.3"
        behavior = "reverse_shell"
    strings:
        $ioc0 = "38.181.219.70" ascii wide nocase
        $ioc0_b64 = "38.181.219.70" base64
        $code0 = "info[\"public_ip\"] = requests.get(\"https://api.ipify.org\", timeou" ascii
        $near0 = "s.sendall(str(info).encode())" ascii
        $near1 = "s.connect((CONTROL_SERVER_IP, CONTROL_SERVER_PORT))" ascii
        $near2 = "s.settimeout(10)  # 设置连接超时 (10秒)" ascii
        $near3 = "print(f\"[{time.ctime()}] 系统信息发送成功.\")" ascii
        $near4 = "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)" ascii
        $near5 = "except Exception as e:" ascii
        $near6 = "print(f\"[{time.ctime()}] 发送信息错误: {e}\")" ascii
        $near7 = "print(f\"[{time.ctime()}] 尝试发送系统信息...\")  # 添加时间戳" ascii
        $near8 = "info = info_queue.get()  # 从队列中获取信息" ascii
        $near9 = "\"\"\"发送系统信息到控制端 (从队列中获取信息)\"\"\"" ascii
        $near10 = "\"\"\"自定义安装命令\"\"\"" ascii
        $near11 = "\"user_ip\": socket.gethostbyname(socket.gethostname())," ascii
        $near12 = "\"username\": getpass.getuser()," ascii
        $near13 = "\"timestamp\": time.time(),  # 添加时间戳" ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or any of ($code*) or 10 of ($near*))
}
