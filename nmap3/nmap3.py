#  nmap3.py
#
#  Copyright 2019 Wangolo Joel <wangolo@ldap.testlumiotic.com>
#
#  This program is free software; you can redistribute it and/or modify
#  it under the terms of the GNU General Public License as published by
#  the Free Software Foundation; either version 2 of the License, or
#  (at your option) any later version.
#
#  This program is distributed in the hope that it will be useful,
#  but WITHOUT ANY WARRANTY; without even the implied warranty of
#  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
#  GNU General Public License for more details.
#
#  You should have received a copy of the GNU General Public License
#  along with this program; if not, write to the Free Software
#  Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston,
#  MA 02110-1301, USA.
#
#

import shlex
import subprocess
import sys
import argparse
import asyncio
import socket
import re
import logging
import threading
import multiprocessing
from xml.etree import ElementTree as ET
from xml.etree.ElementTree import ParseError
from nmap3.nmapparser import NmapCommandParser
from nmap3.utils import get_nmap_path, user_is_root
from nmap3.exceptions import NmapXMLParserError, NmapExecutionError

__author__ = 'Wangolo Joel (inquiry@nmapper.com)'
__version__ = '1.9.3'
__last_modification__ = 'Jun/06/2025'

OS_TYPE = sys.platform

class Nmap(object):
    """
    This nmap class allows us to use the nmap port scanner tool from within python
    by calling nmap3.Nmap()
    """
    
    # 类级别的并发控制
    _process_semaphore = None
    _semaphore_initialized = False
    
    @classmethod
    def _initialize_semaphore(cls):
        if not cls._semaphore_initialized:
            # 默认最大并发数为CPU核心数的2倍
            max_processes = multiprocessing.cpu_count() * 2
            cls._process_semaphore = threading.BoundedSemaphore(max_processes)
            cls._semaphore_initialized = True

    def __init__(self, path:str='', retry_count=3, backoff_factor=2, max_concurrent=0):
        """
        Module initialization

        :param path: Path where nmap is installed on a user system. On linux system it's typically on /usr/bin/nmap.
        :param retry_count: Number of retries for recoverable errors (default: 3)
        :param backoff_factor: Backoff factor for retries (default: 2)
        :param max_concurrent: 最大并发nmap进程数(默认: CPU核心数*2)
        """
        
        # 初始化并发控制信号量
        if not self.__class__._semaphore_initialized:
            if max_concurrent > 0:
                self.__class__._process_semaphore = threading.BoundedSemaphore(max_concurrent)
                self.__class__._semaphore_initialized = True
            else:
                self.__class__._initialize_semaphore()
        
        # 配置日志
        logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
        self.logger = logging.getLogger(__name__)

        self.nmaptool = get_nmap_path(path) # check path, search or raise error
        self.default_args = "{nmap}  {outarg}  -  "
        self.maxport = 65535
        self.target = ""
        self.top_ports = dict()
        self.parser = NmapCommandParser(None)  # 每次实例化一个新的解析器
        self.raw_output = None
        self.as_root = False
        self.retry_count = retry_count
        self.backoff_factor = backoff_factor

    def require_root(self, required=True):
        """
        Call this method to add "sudo" in front of nmap call
        """
        self.as_root = required

    def default_command(self):
        """
        Returns the default nmap command
        that will be chained with all others
        eg nmap -oX -
        """
        if self.as_root:
            return self.default_command_privileged()
        #return self.default_args.format(nmap=self.nmaptool, outarg="-oX")
        return self.default_args.format(nmap=self.nmaptool, outarg="-v -oX") # adding extra verbosity to feed "task_results" output

    def default_command_privileged(self):
        """
        Commands that require root privileges
        """
        if OS_TYPE == 'win32':
            # Elevate privileges and return nmap command
            # For windows now is not fully supported so just return the default
            return self.default_command()
        else:
            return self.default_args.format(nmap=self.nmaptool, outarg="-oX")

    def nmap_version(self):
        """
        Returns nmap version and build details
        """
        # nmap version output is not available in XML format (eg. -oX -)
        output = self.run_command([self.nmaptool, '--version'])
        version_data = {}
        for line in output.splitlines():
            if line.startswith('Nmap version '):
                version_string = line.split(' ')[2]
                version_data['nmap'] = tuple([int(_) for _ in version_string.split('.')])
            elif line.startswith('Compiled with:'):
                compiled_with = line.split(':')[1].strip()
                version_data['compiled_with'] = tuple(compiled_with.split(' '))
            elif line.startswith('Compiled without:'):
                compiled_without = line.split(':')[1].strip()
                version_data['compiled_without'] = tuple(compiled_without.split(' '))
            elif line.startswith('Available nsock engines:'):
                nsock_engines = line.split(':')[1].strip()
                version_data['nsock_engines'] = tuple(nsock_engines.split(' '))
        return version_data

    # Unique method for repetitive tasks - Use of 'target' variable instead of 'host' or 'subnet' - no need to make difference between 2 strings that are used for the same purpose
    def _dns_precheck(self, target):
        """
        DNS预校验，检查目标是否可解析
        """
        try:
            # 处理IPv6格式
            if target.startswith('[') and target.endswith(']'):
                # IPv6格式
                ip_version = 6
            else:
                # IPv4格式
                ip_version = 4

            # 尝试解析
            socket.getaddrinfo(target, None, socket.AF_INET6 if ip_version == 6 else socket.AF_INET)
            return True
        except socket.gaierror as e:
            self.logger.error(f"DNS解析失败: {target} - {e}")
            return False
    
    def scan_command(self, target, arg, args=None, timeout=None, fallback_ipv6=False):
        """
        执行扫描命令，支持DNS预校验和降级策略
        
        :param target: 扫描目标
        :param arg: 扫描参数
        :param args: 额外参数
        :param timeout: 超时时间
        :param fallback_ipv6: 是否在IPv4失败时尝试IPv6
        """
        import time
        
        self.target = target
        max_attempts = self.retry_count + 1
        current_target = target
        attempt = 0

        while attempt < max_attempts:
            try:
                # DNS预校验
                if not self._dns_precheck(current_target):
                    if fallback_ipv6 and ':' not in current_target and attempt == 0:
                        # 首次尝试失败且支持IPv6降级，切换到IPv6格式
                        self.logger.info(f"尝试IPv6降级: {current_target}")
                        current_target = "[" + current_target + "]"  # IPv6格式
                        attempt += 1
                        continue  # 切换目标后重新尝试
                    elif attempt < max_attempts - 1:
                        # 还有重试机会
                        attempt += 1
                        continue
                    else:
                        raise NmapDNSResolutionError(current_target)

                # 构建命令
                command_args = "{target}  {default}".format(target=current_target, default=arg)
                scancommand = self.default_command() + command_args
                if args:
                    scancommand += " {0}".format(args)

                scan_shlex = shlex.split(scancommand)
                self.logger.info(f"执行扫描命令 (尝试 {attempt + 1}/{max_attempts}): {' '.join(scan_shlex)}")

                output = self.run_command(scan_shlex, timeout=timeout)

                # 检查是否为有效的XML输出
                if not output.startswith('<?xml'):
                    error_match = re.search(r'(Host seems down|Connection timed out|Network is unreachable)', output)
                    if error_match:
                        if attempt < max_attempts - 1:
                            wait_time = self.backoff_factor ** attempt
                            self.logger.info(f"扫描失败，{wait_time}秒后重试: {error_match.group(1)} - {current_target}")
                            time.sleep(wait_time)
                            attempt += 1
                            continue
                        else:
                            raise NmapExecutionError(f"扫描失败: {error_match.group(1)} - {target}")
                    else:
                        raise NmapXMLParserError(f"无效的XML输出: {output[:100]}...")

                xml_root = self.get_xml_et(output)
                self.logger.info(f"扫描成功完成: {target}")
                return xml_root

            except (NmapExecutionError, NmapNetworkTimeoutError, socket.timeout) as e:
                if isinstance(e, NmapExecutionError) and "DNS解析失败" in str(e):
                    # DNS解析失败的情况已在上处理
                    attempt += 1
                    continue

                if attempt < max_attempts - 1:
                    wait_time = self.backoff_factor ** attempt
                    self.logger.info(f"扫描失败，{wait_time}秒后重试({attempt + 1}/{self.retry_count}): {e}")
                    time.sleep(wait_time)
                    attempt += 1
                    continue
                else:
                    self.logger.error(f"所有IPv4扫描尝试失败: {e}")

            except Exception as e:
                self.logger.error(f"扫描失败(不可重试): {e}")
                raise

        # IPv4所有尝试失败后，尝试IPv6降级
        if fallback_ipv6 and ':' not in target:
            try:
                self.logger.info(f"IPv4扫描失败，尝试IPv6扫描: {target}")
                ipv6_target = "[" + target + "]"
                ipv6_command_args = "{target}  {default}".format(target=ipv6_target, default=arg)
                ipv6_scancommand = self.default_command() + ipv6_command_args + (" {0}".format(args) if args else "")
                ipv6_scan_shlex = shlex.split(ipv6_scancommand)
                ipv6_output = self.run_command(ipv6_scan_shlex, timeout=timeout)

                if ipv6_output.startswith('<?xml'):
                    xml_root = self.get_xml_et(ipv6_output)
                    self.logger.info(f"IPv6扫描成功完成: {target}")
                    return xml_root
                
                self.logger.error(f"IPv6扫描返回无效输出: {ipv6_output[:100]}...")
                raise NmapExecutionError(f"IPv6扫描失败: 无效输出")

            except Exception as ipv6_e:
                self.logger.error(f"IPv6扫描失败: {ipv6_e}")
                raise

        # 所有尝试失败
        raise NmapExecutionError(f"所有扫描尝试失败: {target}")

    def scan_top_ports(self, target, default=10, args=None, timeout=None, fallback_ipv6=False):
        """
        Perform nmap's top ports scan

        :param: target can be IP or domain
        :param: default is the default top port
        :param: fallback_ipv6: 是否在IPv4失败时尝试IPv6

        This top port requires root previledges
        """
        if (default > self.maxport):
            raise ValueError("Port can not be greater than default 65535")
        
        arg = "--top-ports {0}".format(default)
        xml_root = self.scan_command(target=target, arg=arg, args=args, timeout=timeout, fallback_ipv6=fallback_ipv6)
        self.top_ports = self.parser.filter_top_ports(xml_root)
        return self.top_ports

    def nmap_dns_brute_script(self, target, dns_brute="--script dns-brute.nse", args=None, timeout=None, fallback_ipv6=False):
        """
        Perform nmap scan using the dns-brute script

        :param: target can be IP or domain
        :param: default is the default top port
        :param: fallback_ipv6: 是否在IPv4失败时尝试IPv6

        nmap -oX - nmmapper.com --script dns-brute.nse
        """
        xml_root = self.scan_command(target=target, arg=dns_brute, args=args, timeout=timeout, fallback_ipv6=fallback_ipv6)
        subdomains = self.parser.filter_subdomains(xml_root)
        return subdomains

    def nmap_version_detection(self, target, arg="-sV", args=None, timeout=None, fallback_ipv6=False):
        """
        Perform nmap scan using the dns-brute script

        :param: target can be IP or domain
        :param: fallback_ipv6: 是否在IPv4失败时尝试IPv6

        nmap -oX - nmmapper.com --script dns-brute.nse
        """
        xml_root = self.scan_command(target=target, arg=arg, args=args, timeout=timeout, fallback_ipv6=fallback_ipv6)
        services = self.parser.filter_top_ports(xml_root)
        return services

    # Using of basic options for stealth scan
    @user_is_root
    def nmap_stealth_scan(self, target, arg="-Pn -sZ", args=None, timeout=None, fallback_ipv6=False):
        """
        nmap -oX - nmmapper.com -Pn -sZ
        """
        xml_root = self.scan_command(target=target, arg=arg, args=args, timeout=timeout, fallback_ipv6=fallback_ipv6)
        self.top_ports = self.parser.filter_top_ports(xml_root)
        return self.top_ports

    @user_is_root
    def nmap_detect_firewall(self, target, arg="-sA", args=None, timeout=None, fallback_ipv6=False):  # requires root
        """
        nmap -oX - nmmapper.com -sA
        @ TODO
        """
        return self.scan_command(target=target, arg=arg, args=args, timeout=timeout, fallback_ipv6=fallback_ipv6)
        # TODO

    @user_is_root
    def nmap_os_detection(self, target, arg="-O", args=None, timeout=None, fallback_ipv6=False):  # requires root
        """
        nmap -oX - nmmapper.com -O
        NOTE: Requires root
        """
        xml_root = self.scan_command(target=target, arg=arg, args=args, timeout=timeout, fallback_ipv6=fallback_ipv6)
        results = self.parser.os_identifier_parser(xml_root)
        return results

    def nmap_subnet_scan(self, target, arg="-p-", args=None, timeout=None, fallback_ipv6=False):  # requires root
        """
        nmap -oX - nmmapper.com -p-
        NOTE: Requires root
        """
        xml_root = self.scan_command(target=target, arg=arg, args=args, timeout=timeout, fallback_ipv6=fallback_ipv6)
        results = self.parser.filter_top_ports(xml_root)
        return results

    def nmap_list_scan(self, target, arg="-sL", args=None, timeout=None, fallback_ipv6=False):  # requires root
        """
        The list scan is a degenerate form of target discovery that simply lists each target of the network(s)
        specified, without sending any packets to the target targets.

        NOTE: /usr/bin/nmap  -oX  -  192.168.178.1/24  -sL
        """
        self.target = target
        xml_root = self.scan_command(target=target, arg=arg, args=args, timeout=timeout, fallback_ipv6=fallback_ipv6)
        results = self.parser.filter_top_ports(xml_root)
        return results

    def run_command(self, cmd, timeout=None):
        """
        Runs the nmap command using popen with layered timeout control

        @param: cmd--> the command we want run eg /usr/bin/nmap -oX -  nmmapper.com --top-ports 10
        @param: timeout--> Total command subprocess timeout in seconds (default: 300)
        
        分层超时设计:
        1. 进程启动超时: 确保nmap进程能在规定时间内启动
        2. 目标响应超时: 确保目标能在规定时间内开始响应
        3. 总扫描超时: 确保整个扫描过程不超过最大允许时间
        """
        import time
        import threading
        
        # 默认超时设置
        PROCESS_START_TIMEOUT = 5  # 进程启动超时
        TARGET_RESPONSE_TIMEOUT = 30  # 目标响应超时
        TOTAL_TIMEOUT = timeout or 300  # 总超时
        
        # 并发控制：获取信号量
        with self.__class__._process_semaphore:
            self.logger.info(f"获取到并发信号量，当前可用: {self.__class__._process_semaphore._value}")
            
            sub_proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    bufsize=1,
                    universal_newlines=True
                    )
        
        output = []
        errs = []
        process_started = threading.Event()
        first_response_received = threading.Event()
        total_scan_complete = threading.Event()
        
        def read_stdout():
            """读取标准输出的线程函数"""
            try:
                process_started.set()  # 标记进程已启动
                self.logger.debug("开始读取stdout")
                
                for line in iter(sub_proc.stdout.readline, ''):
                    output.append(line)
                    if not first_response_received.is_set():
                        first_response_received.set()  # 标记首次响应
                        self.logger.debug("收到首次响应")
                
                total_scan_complete.set()  # 标记扫描完成
                self.logger.debug("stdout读取完成")
            except Exception as e:
                self.logger.error(f"读取stdout失败: {e}")
            finally:
                sub_proc.stdout.close()
        
        def read_stderr():
            """读取标准错误的线程函数"""
            try:
                self.logger.debug("开始读取stderr")
                error_output = sub_proc.stderr.read()
                if error_output:
                    errs.append(error_output)
                self.logger.debug("stderr读取完成")
            except Exception as e:
                self.logger.error(f"读取stderr失败: {e}")
            finally:
                sub_proc.stderr.close()
        
        try:
            self.logger.info(f"开始执行nmap命令: {' '.join(cmd)}")
            
            # 启动线程读取输出
            stdout_thread = threading.Thread(target=read_stdout, daemon=True)
            stderr_thread = threading.Thread(target=read_stderr, daemon=True)
            stdout_thread.start()
            stderr_thread.start()
            
            # 1. 等待进程启动
            if not process_started.wait(timeout=PROCESS_START_TIMEOUT):
                self.logger.error(f"进程启动超时 ({PROCESS_START_TIMEOUT}s): {' '.join(cmd)}")
                sub_proc.kill()
                raise NmapNetworkTimeoutError(PROCESS_START_TIMEOUT, "Process start timeout")
            
            # 2. 等待首次响应
            if not first_response_received.wait(timeout=TARGET_RESPONSE_TIMEOUT):
                self.logger.error(f"目标响应超时 ({TARGET_RESPONSE_TIMEOUT}s): {' '.join(cmd)}")
                sub_proc.kill()
                raise NmapNetworkTimeoutError(TARGET_RESPONSE_TIMEOUT, "Target response timeout")
            
            # 3. 等待总扫描完成
            remaining_time = TOTAL_TIMEOUT - TARGET_RESPONSE_TIMEOUT
            if not total_scan_complete.wait(timeout=remaining_time):
                self.logger.error(f"总扫描超时 ({TOTAL_TIMEOUT}s): {' '.join(cmd)}")
                sub_proc.kill()
                raise NmapNetworkTimeoutError(TOTAL_TIMEOUT, "Total scan timeout")
            
            # 等待线程结束
            stdout_thread.join(timeout=5)
            stderr_thread.join(timeout=5)
            
        except Exception as e:
            sub_proc.kill()
            # 清理线程
            stdout_thread.join(timeout=1) if 'stdout_thread' in locals() else None
            stderr_thread.join(timeout=1) if 'stderr_thread' in locals() else None
            
            if isinstance(e, NmapNetworkTimeoutError):
                raise e
            elif isinstance(e, TimeoutError):
                raise NmapNetworkTimeoutError(timeout if timeout else TOTAL_TIMEOUT, str(e))
            else:
                self.logger.error(f"命令执行异常: {' '.join(cmd)} - {e}", exc_info=True)
                raise NmapExecutionError(f"Command execution failed: {e}")
        
        finally:
            # 确保进程被终止
            if sub_proc.poll() is None:
                sub_proc.kill()
            
            # 关闭文件描述符
            try:
                sub_proc.stdout.close()
            except:
                pass
            try:
                sub_proc.stderr.close()
            except:
                pass
        
        # 处理结果
        output_str = ''.join(output).strip()
        errs_str = ''.join(errs).strip()
        
        if sub_proc.poll() != 0:
            self.logger.error(f"nmap进程退出码: {sub_proc.poll()}")
            
            # 识别错误类型并抛出特定异常
            if errs_str:
                if "Host seems down" in errs_str or "Connection timed out" in errs_str:
                    raise NmapTargetUnreachableError(self.target)
                elif "Permission denied" in errs_str or "you must be root" in errs_str:
                    raise NmapPermissionError()
                elif "Too many open files" in errs_str or "Resource temporarily unavailable" in errs_str:
                    raise NmapResourceError()
            
            # 清理临时文件
            self._cleanup_temp_files(cmd)
            
            raise NmapExecutionError(
                f"Command failed with exit code {sub_proc.poll()}",
                code=sub_proc.poll(),
                details=errs_str
            )
        
        self.logger.info(f"nmap命令执行成功: {' '.join(cmd)}")
        return output_str
    
    def _cleanup_temp_files(self, cmd):
        """
        清理nmap命令可能产生的临时文件
        """
        try:
            # 检查命令中是否有输出文件
            cmd_str = ' '.join(cmd)
            # 匹配各种输出格式: -oX, --output-xml, -oN, --output-normal等
            output_files = re.findall(r'(\-o[XNSGVC]|\--output\-(xml|normal|script|grepable|version|csv))\s+([a-zA-Z0-9_\-\./]+)', cmd_str)
            
            for _, _, filename in output_files:
                if os.path.exists(filename):
                    os.remove(filename)
                    self.logger.info(f"清理临时文件: {filename}")
                    
        except Exception as e:
            self.logger.warning(f"清理临时文件失败: {e}")
            
    def get_xml_et(self, command_output):
        """
        @ return xml ET
        """
        try:
            self.raw_output = command_output
            return ET.fromstring(command_output)
        except ParseError:
            raise NmapXMLParserError()


    def get_success_xml_et(self,file_name):
        root = ET.Element("root")
        success = ET.SubElement(root, "success")
        success.text = "Nmap scan completed successfully."
        file_path = ET.SubElement(root, "file_path")
        file_path.text = "{}".format(file_name)
        ET.ElementTree(root)
        return root

class NmapScanTechniques(Nmap):
    """
    Extends Nmap to include nmap commands
    with different scan techniques

    This scan techniques include

    1) TCP SYN Scan (-sS)
    2) TCP connect() scan (-sT)
    3) FIN Scan (-sF)
    4) Ping Scan (-sP)
    5) Idle Scan (-sI)
    6) UDP Scan (-sU)
    7) IP Scan (-sO)
    """

    def __init__(self, path:str=''):
        super(NmapScanTechniques, self).__init__(path=path)

        self.sync_scan = "-sS"
        self.tcp_connt = "-sT"
        self.fin_scan = "-sF"
        self.ping_scan = "-sP"
        self.idle_scan = "-sL"
        self.udp_scan = "-sU"
        self.ip_scan = "-sO"
        self.parser = NmapCommandParser(None)

    # Unique method for repetitive tasks - Use of 'target' variable instead of 'host' or 'subnet' - no need to make difference between 2 strings that are used for the same purpose. Creating a scan template as a switcher
    def scan_command(self, scan_type, target, args, timeout=None):
        def tpl(i):
            scan_template = {
                1: self.fin_scan,
                2: self.sync_scan,
                3: self.tcp_connt,
                4: self.ping_scan,
                5: self.idle_scan,
                6: self.udp_scan,
                7: self.ip_scan
            }

            return scan_template.get(i)

        for i in range(1, 8):
            if scan_type == tpl(i):
                scan = " {target} {default}".format(target=target, default=scan_type)
                scan_type_command = self.default_command() + scan

                if (args):
                    scan_type_command += " {0}".format(args)

                scan_shlex = shlex.split(scan_type_command)

                # Use the ping scan parser
                output = self.run_command(scan_shlex, timeout=timeout)
                xml_root = self.get_xml_et(output)

                return xml_root
        raise Exception("Something went wrong")
            

    @user_is_root
    def nmap_fin_scan(self, target, args=None):
        """
        Perform scan using nmap's fin scan

        @cmd nmap -sF 192.168.178.1

        """
        xml_root = self.scan_command(self.fin_scan, target=target, args=args)
        results = self.parser.filter_top_ports(xml_root)
        return results
    
    @user_is_root
    def nmap_syn_scan(self, target, args=None):
        """
        Perform syn scan on this given
        target

        @cmd nmap -sS 192.168.178.1
        """
        xml_root = self.scan_command(self.sync_scan, target=target, args=args)
        results = self.parser.filter_top_ports(xml_root)
        return results

    def nmap_tcp_scan(self, target, args=None):
        """
        Scan target using the nmap tcp connect

        @cmd nmap -sT 192.168.178.1
        """
        if (args):
            assert (isinstance(args, str)), "Expected string got {0} instead".format(type(args))
        xml_root = self.scan_command(self.tcp_connt, target=target, args=args)
        results = self.parser.filter_top_ports(xml_root)
        return results
    
    @user_is_root
    def nmap_udp_scan(self, target, args=None):
        """
        Scan target using the nmap tcp connect

        @cmd nmap -sU 192.168.178.1
        """

        if (args):
            assert (isinstance(args, str)), "Expected string got {0} instead".format(type(args))
        xml_root = self.scan_command(self.udp_scan, target=target, args=args)
        results = self.parser.filter_top_ports(xml_root)
        return results

    def nmap_ping_scan(self, target, args=None):
        """
        Scan target using nmaps' ping scan

        @cmd nmap -sP 192.168.178.1
        """
        xml_root = self.scan_command(self.ping_scan, target=target, args=args)
        results = self.parser.filter_top_ports(xml_root)
        return results

    def nmap_idle_scan(self, target, args=None):
        """
        Using nmap idle_scan

        @cmd nmap -sL 192.168.178.1
        """
        xml_root = self.scan_command(self.idle_scan, target=target, args=args)
        results = self.parser.filter_top_ports(xml_root)
        return results

    def nmap_ip_scan(self, target, args=None):
        """
        Using nmap ip_scan

        @cmd nmap -sO 192.168.178.1
        """
        xml_root = self.scan_command(self.ip_scan, target=target, args=args)
        results = self.parser.filter_top_ports(xml_root)
        return results

class NmapHostDiscovery(Nmap):
    """
    This object will perform host discovery

    1) Only port scan    (-Pn)
    2) Only host discover    (-sn)
    3) Arp discovery on a local network  (-PR)
    4) Disable DNS resolution    (-n)
    """

    def __init__(self, path:str=''):
        super(NmapHostDiscovery, self).__init__(path=path)

        self.port_scan_only = "-Pn"
        self.no_port_scan = "-sn"
        self.arp_discovery = "-PR"
        self.disable_dns = "-n"
        self.parser = NmapCommandParser(None)

    def scan_command(self, scan_type, target, args, timeout=None):
        def tpl(i):
            scan_template = {
                1: self.port_scan_only,
                2: self.no_port_scan,
                3: self.arp_discovery,
                4: self.disable_dns
            }

            return scan_template.get(i)

        for i in range(1, 5):
            if scan_type == tpl(i):
                scan = " {target} {default}".format(target=target, default=scan_type)
                scan_type_command = self.default_command() + scan

                if (args):
                    scan_type_command += " {0}".format(args)

                scan_shlex = shlex.split(scan_type_command)

                # Use the ping scan parser
                output = self.run_command(scan_shlex, timeout=timeout)
                xml_root = self.get_xml_et(output)

                return xml_root
        raise Exception("Something went wrong")

    def nmap_portscan_only(self, target, args=None):
        """
        Scan target using the nmap tcp connect

        @cmd nmap -Pn 192.168.178.1
        """
        xml_root = self.scan_command(self.port_scan_only, target=target, args=args)
        results = self.parser.filter_top_ports(xml_root)
        return results

    def nmap_no_portscan(self, target, args=None):
        """
        Scan target using the nmap tcp connect

        @cmd nmap -sn 192.168.178.1
        """
        if (args):
            assert (isinstance(args, str)), "Expected string got {0} instead".format(type(args))
        xml_root = self.scan_command(self.no_port_scan, target=target, args=args)
        results = self.parser.filter_top_ports(xml_root)
        return results

    def nmap_arp_discovery(self, target, args=None):
        """
        Scan target using the nmap tcp connect
        @cmd nmap -PR 192.168.178.1
        """
        if (args):
            assert (isinstance(args, str)), "Expected string got {0} instead".format(type(args))
        xml_root = self.scan_command(self.arp_discovery, target=target, args=args)
        results = self.parser.filter_top_ports(xml_root)
        return results

    def nmap_disable_dns(self, target, args=None):
        """
        Scan target using the nmap tcp connect
        @cmd nmap -n 192.168.178.1
        """
        if (args):
            assert (isinstance(args, str)), "Expected string got {0} instead".format(type(args))
        xml_root = self.scan_command(self.disable_dns, target=target, args=args)
        results = self.parser.filter_top_ports(xml_root)
        return results

class NmapAsync(Nmap):
    def __init__(self, path:str=''):
        super(NmapAsync, self).__init__(path=path)
        self.stdout = asyncio.subprocess.PIPE
        self.stderr = asyncio.subprocess.PIPE
        
    async def run_command(self, cmd, timeout=None):        
        process = await asyncio.create_subprocess_shell(
                cmd,
                stdout=self.stdout,
                stderr=self.stderr
                )
            
        try:
            data, stderr = await process.communicate()
        except Exception as e:
            raise (e)
        else:
            if 0 != process.returncode:
                raise NmapExecutionError(
                    'Error during command: "' + ' '.join(cmd) + '"\n\n' + \
                    stderr.decode('utf8')
                    )

            # Response is bytes so decode the output and return
            return data.decode('utf8').strip()
    
    async def scan_command(self, target, arg, args=None, timeout=None):
        self.target = target

        command_args = "{target}  {default}".format(target=target, default=arg)
        scancommand = self.default_command() + command_args
        if (args):
            scancommand += " {0}".format(args)

        output = await self.run_command(scancommand, timeout=timeout)
        xml_root = self.get_xml_et(output)

        return xml_root
        
    async def scan_top_ports(self, target, default=10, args=None, timeout=None):
        top_port_args = " {target} --top-ports {default}".format(target=target, default=default)
        command = self.default_command() + top_port_args
        if (args):
            command += " {0}".format(args)

        output = await self.run_command(command, timeout=timeout)
        if not output:
            raise ValueError("Unable to perform requested command")

        self.top_ports = self.parser.filter_top_ports(self.get_xml_et(output))
        return self.top_ports
    
    async def nmap_dns_brute_script(self, target, dns_brute="--script dns-brute.nse", args=None, timeout=None):
        self.target = target

        dns_brute_args = "{target}  {default}".format(target=target, default=dns_brute)
        dns_brute_command = self.default_command() + dns_brute_args
        
        if args:
            dns_brute_command += " {0}".format(args)
            
        # Run the command and get the output
        output = await self.run_command(dns_brute_command, timeout=timeout)
        subdomains = self.parser.filter_subdomains(self.get_xml_et(output))
        return subdomains

    async def nmap_version_detection(self, target, arg="-sV", args=None, timeout=None):
        xml_root = await self.scan_command(target=target, arg=arg, timeout=timeout)
        services = self.parser.filter_top_ports(xml_root)
        return services

    async def nmap_stealth_scan(self, target, arg="-Pn -sZ", args=None):
        xml_root = await self.scan_command(target=target, arg=arg, args=args)
        self.top_ports = self.parser.filter_top_ports(xml_root)
        return self.top_ports

    async def nmap_os_detection(self, target, arg="-O", args=None):  # requires root
        xml_root = await self.scan_command(target=target, arg=arg, args=args)
        results = self.parser.os_identifier_parser(xml_root)
        return results

    async def nmap_subnet_scan(self, target, arg="-p-", args=None):  # requires root
        xml_root = await self.scan_command(target=target, arg=arg, args=args)
        results = self.parser.filter_top_ports(xml_root)
        return results

    async def nmap_list_scan(self, target, arg="-sL", args=None):  # requires root
        xml_root = await self.scan_command(target=target, arg=arg, args=args)
        results = self.parser.filter_top_ports(xml_root)
        return results

class NmapScanTechniquesAsync(NmapAsync,NmapScanTechniques):
    def __init__(self, path:str=''):
        super(NmapScanTechniquesAsync, self).__init__(path=path)
        self.udp_scan = "-sU"
        
    async def scan_command(self, scan_type, target, args, timeout=None):
        def tpl(i):
            scan_template = {
                1: self.fin_scan,
                2: self.sync_scan,
                3: self.tcp_connt,
                4: self.ping_scan,
                5: self.idle_scan,
                6: self.udp_scan,
                7: self.ip_scan
            }

            return scan_template.get(i)

        for i in range(1, 8):
            if scan_type == tpl(i):
                scan = " {target} {default}".format(target=target, default=scan_type)
                scan_type_command = self.default_command() + scan

                if (args):
                    scan_type_command += " {0}".format(args)

                output = await self.run_command(scan_type_command, timeout=timeout)
                xml_root = self.get_xml_et(output)

                return xml_root
        raise Exception("Something went wrong")
    
    async def nmap_udp_scan(self, target, args=None):
        if (args):
            assert (isinstance(args, str)), "Expected string got {0} instead".format(type(args))
        xml_root = await self.scan_command(self.udp_scan, target=target, args=args)
        results = self.parser.filter_top_ports(xml_root)
        return results
        
if __name__ == "__main__":
    parser = argparse.ArgumentParser(prog="Python3 nmap")
    parser.add_argument('-d', '--d', help='Help', required=True)
    args = parser.parse_args()
    
    nmap = NmapScanTechniquesAsync()
    asyncio.run(nmap.nmap_udp_scan(target='127.0.0.1'))
