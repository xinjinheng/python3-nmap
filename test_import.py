import nmap3
import socket
print('模块导入成功')

# 测试DNS解析函数
nmap = nmap3.Nmap()
print('Nmap对象创建成功')

# 测试本地解析
print('测试本地DNS解析:')
try:
    result = nmap._dns_precheck('127.0.0.1')
    print(f'127.0.0.1 解析结果: {result}')
except Exception as e:
    print(f'解析失败: {e}')
    import traceback
    traceback.print_exc()