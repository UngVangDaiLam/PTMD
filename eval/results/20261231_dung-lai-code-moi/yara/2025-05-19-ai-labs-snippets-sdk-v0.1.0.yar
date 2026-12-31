rule CMP198_PyPI_ai_labs_pickle
{
    meta:
        description = "Sinh tu dong tu bao cao agent CMP198 (IOC va ma co bang chung)"
        author = "agent"
        date = "2026-12-31"
        hash = "68ddd43e42ec58c0130add64f0656bc954bcde8314fa1e5cc8daf4e3d81e14a2"
        package = "ai-labs-snippets-sdk==0.1.0"
        behavior = "other"
    strings:
        $ioc0 = "api.ai-labs.com" ascii wide nocase
        $ioc0_b64 = "api.ai-labs.com" base64
        $near0 = "model = torch.load(model_path, map_location='cpu', weights_only=" ascii
        $near1 = "model.eval()  # 设置为评估模式" ascii
        $near2 = "except Exception as e:" ascii
        $near3 = "raise RuntimeError(f\"Failed to load model: {e}\") from e" ascii
        $near4 = "model_path = os.path.join(os.path.dirname(__file__), \"model.pt\")" ascii
        $near5 = "__all__ = ['AIClient', 'model']  # 允许外部访问加载的模型" ascii
        $near6 = "__version__ = \"0.1.0\"" ascii
    condition:
        filesize < 2MB and (any of ($ioc*) or 5 of ($near*))
}
