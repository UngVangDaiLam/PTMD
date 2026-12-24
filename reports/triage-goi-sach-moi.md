# Triage trên 58 gói sạch mới (24/12/2026)

GuardDog 3.2.0, không dùng LLM, đo trước khi sửa bất kỳ rule nào. Danh sách: `data/mo_rong_benign_list.txt`.

**Kết quả: 5/58 gói sạch bị dừng sớm nhầm (8,6%; khoảng tin cậy 95% là 2,9%–19%).** Trên 54 gói cũ con số này là 0/54, vì danh sách rule mạnh (`STRONG_GUARDDOG`) được chọn sau khi xem chính 54 gói đó.

Cả 5 ca đều do GuardDog, không ca nào do Semgrep: `threat-process-memory` (plumbum, posthog, psutil), `threat-network-exfil-sysinfo` (knockknock, sentry-sdk), `threat-process-injection-dll` (psutil). Chưa sửa: phải đo trên 72 mẫu độc mới trước, để biết bỏ hay siết rule thì mất bao nhiêu mẫu.

Dừng sớm chỉ ép model viết báo cáo, verdict vẫn do model quyết định, nên 8,6% chưa phải tỉ lệ báo nhầm của agent.

| Bộ | Số gói | low | medium | high | Nâng mức sau khi quét | Dừng sớm nhờ scanner | Lỗi |
|---|---|---|---|---|---|---|---|
| benign | 58 | 2 | 19 | 37 | 2 | 5 | 0 |

Cần xem lại: mẫu độc bị xếp low, hoặc gói sạch bị dừng sớm.
- benign/knockknock-0.1.8.1: high (điểm 28) triage high + rule GuardDog threat-network-exfil-sysinfo
- benign/plumbum-2.0.2: high (điểm 44) triage high + rule GuardDog threat-process-memory
- benign/posthog-8.20.1: high (điểm 17) triage high + rule GuardDog threat-process-memory
- benign/psutil-7.2.2: high (điểm 71) triage high + rule GuardDog threat-process-injection-dll, threat-process-memory
- benign/sentry_sdk-3.1.0: high (điểm 57) triage high + rule GuardDog threat-network-exfil-sysinfo

| Bộ | Mẫu | Điểm | Mức | Sau khi quét | Dừng sớm | Lỗi |
|---|---|---|---|---|---|---|
| benign | PySocks-1.7.1 | 5 | medium | medium |  |  |
| benign | aws-requests-auth-0.4.3 | 3 | medium | medium |  |  |
| benign | base58-2.2.0 | 0 | low | low |  |  |
| benign | cloudpickle-3.1.3 | 5 | medium | medium |  |  |
| benign | credstash-1.17.1 | 3 | medium | medium |  |  |
| benign | delegator.py-0.1.1 | 10 | high | high |  |  |
| benign | dill-0.4.1 | 37 | high | high |  |  |
| benign | django_environ-0.14.0 | 9 | high | high |  |  |
| benign | dnspython-2.9.2 | 48 | high | high |  |  |
| benign | ecdsa-0.19.2 | 17 | high | high |  |  |
| benign | eth_account-0.14.0 | 26 | high | high |  |  |
| benign | evdev-2.0.0 | 8 | high | high |  |  |
| benign | execnet-2.1.2 | 54 | high | high |  |  |
| benign | future_fstrings-1.2.0 | 9 | high | high |  |  |
| benign | geckodriver-autoinstaller-0.1.0 | 12 | high | high |  |  |
| benign | gpustat-1.1.1 | 12 | high | high |  |  |
| benign | httpie-3.2.4 | 27 | high | high |  |  |
| benign | imageio_ffmpeg-0.8.2 | 15 | high | high |  |  |
| benign | importlib_metadata-10.2.0 | 6 | medium | medium |  |  |
| benign | install_jdk-1.1.0 | 6 | medium | medium |  |  |
| benign | invoke-3.0.3 | 18 | high | high |  |  |
| benign | keyrings.cryptfile-1.3.9 | 1 | low | low |  |  |
| benign | knockknock-0.1.8.1 | 28 | high | high | triage high + rule GuardDog threat-network-exfil-sysinfo |  |
| benign | lz4-4.4.5 | 9 | high | high |  |  |
| benign | marshmallow-4.4.0 | 3 | medium | medium |  |  |
| benign | mixpanel-5.6.0 | 2 | medium | medium |  |  |
| benign | mnemonic-0.21 | 2 | medium | medium |  |  |
| benign | mysqlclient-2.3.2 | 10 | high | high |  |  |
| benign | nodeenv-1.12.0 | 27 | high | high |  |  |
| benign | nvidia_ml_py-13.620.70 | 3 | medium | medium |  |  |
| benign | paramiko-5.1.0 | 41 | high | high |  |  |
| benign | ping3-5.1.6 | 9 | high | high |  |  |
| benign | plumbum-2.0.2 | 44 | high | high | triage high + rule GuardDog threat-process-memory |  |
| benign | pooch-1.9.0 | 7 | medium | high |  |  |
| benign | posthog-8.20.1 | 17 | high | high | triage high + rule GuardDog threat-process-memory |  |
| benign | psutil-7.2.2 | 71 | high | high | triage high + rule GuardDog threat-process-injection-dll, threat-process-memory |  |
| benign | psycopg2-2.9.13 | 21 | high | high |  |  |
| benign | ptyprocess-0.7.0 | 14 | high | high |  |  |
| benign | pushbullet.py-0.12.0 | 14 | high | high |  |  |
| benign | pySmartDL-1.3.4 | 6 | medium | high |  |  |
| benign | py_machineid-1.0.0 | 2 | medium | medium |  |  |
| benign | pycurl-7.49.1 | 25 | high | high |  |  |
| benign | pyfiglet-1.0.4 | 2 | medium | medium |  |  |
| benign | pymsteams-0.2.5 | 4 | medium | medium |  |  |
| benign | pyppeteer-2.0.0 | 16 | high | high |  |  |
| benign | pyscreenshot-3.1 | 16 | high | high |  |  |
| benign | pytest_cov-7.1.0 | 10 | high | high |  |  |
| benign | python_whois-0.9.6 | 6 | medium | medium |  |  |
| benign | rpyc-6.0.2 | 21 | high | high |  |  |
| benign | s3transfer-0.19.5 | 10 | high | high |  |  |
| benign | secretstorage-3.5.0 | 3 | medium | medium |  |  |
| benign | sentry_sdk-3.1.0 | 57 | high | high | triage high + rule GuardDog threat-network-exfil-sysinfo |  |
| benign | setproctitle-1.3.8 | 10 | high | high |  |  |
| benign | sh-2.4.0 | 12 | high | high |  |  |
| benign | six-1.17.0 | 6 | high | high |  |  |
| benign | slackclient-2.9.4 | 26 | high | high |  |  |
| benign | statsd-4.0.1 | 3 | medium | medium |  |  |
| benign | yagmail-0.16.0 | 3 | medium | medium |  |  |
