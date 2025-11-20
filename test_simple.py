import nmap3
import logging

# 配置日志
logging.basicConfig(level=logging.INFO)

# 创建nmap3对象
nmap = nmap3.Nmap()

# 测试简单扫描
print("测试本地主机扫描...")
try:
    # 只扫描127.0.0.1的几个常用端口
    result = nmap.scan_top_ports("127.0.0.1", default=5, timeout=10)
    print(f"扫描结果: {result}")
    print("测试成功")
except Exception as e:
    print(f"测试失败: {e}")
    import traceback
    traceback.print_exc()