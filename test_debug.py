import sys
import os
import traceback

# 确保能导入nmap3
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

try:
    print("尝试导入nmap3...")
    import nmap3
    print("nmap3导入成功")
    
    print("尝试创建Nmap对象...")
    nmap = nmap3.Nmap()
    print("Nmap对象创建成功")
    
    print("尝试获取nmap路径...")
    from nmap3.utils import get_nmap_path
    nmap_path = get_nmap_path()
    print(f"nmap路径: {nmap_path}")
    
    print("测试完成")
    
except Exception as e:
    print(f"测试失败: {e}")
    traceback.print_exc()