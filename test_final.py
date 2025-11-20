import nmap3
import logging
import sys

# 配置日志
logging.basicConfig(level=logging.INFO, format='%(levelname)s: %(message)s')

# 创建Nmap对象
nmap = nmap3.Nmap()

try:
    # 测试扫描本地主机
    result = nmap.scan_top_ports('127.0.0.1', default=5)
    print('扫描结果:', result)
    print('扫描完成')
except Exception as e:
    print('扫描失败:', e)
    import traceback
    traceback.print_exc()