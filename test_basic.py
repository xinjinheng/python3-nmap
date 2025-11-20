print('Hello World!')

# 测试基本的导入
import sys
print('Python版本:', sys.version)

# 测试socket模块
import socket
print('Socket模块导入成功')

try:
    # 测试本地解析
    result = socket.getaddrinfo('127.0.0.1', None, socket.AF_INET)
    print(f'127.0.0.1 解析结果: {result}')
except Exception as e:
    print(f'解析失败: {e}')
    import traceback
    traceback.print_exc()