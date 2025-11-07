# -*- coding: utf-8 -*-
"""
扫描环境模块 - 将扫描过程抽象为部分可观测马尔可夫决策过程(POMDP)
"""

import logging
import random
import time
from typing import Dict, Any, Tuple

logger = logging.getLogger(__name__)

class ScanEnvironment:
    def __init__(self, target_network: Dict[str, Any]):
        """
        初始化扫描环境
        
        :param target_network: 目标网络信息
        """
        self.target_network = target_network
        self.target_ips = target_network.get("ips", [])
        self.target_ports = target_network.get("ports", list(range(1, 65536)))
        self.total_ports = len(self.target_ports)
        
        # 状态空间
        self.state = {
            "scan_progress": 0.0,  # 扫描进度 (0-1)
            "response_rate": 0.0,   # 响应率 (0-1)
            "avg_response_time": 0.0,  # 平均响应时间 (ms)
            "anomaly_ratio": 0.0,   # 异常包比例 (0-1)
            "cpu_usage": 0.0,       # CPU使用率 (0-1)
            "bandwidth_usage": 0.0, # 带宽使用率 (0-1)
            "intercept_count": 0,   # 被拦截次数
            "high_risk_ports_found": 0,  # 发现的高危端口数量
            "vulnerabilities_found": 0    # 发现的漏洞数量
        }
        
        # 动作空间
        self.action_space = {
            "scan_rate": [10, 1000],  # 扫描速率 (包/秒)
            "port_order": ["random", "topological", "sequential"],  # 端口扫描顺序
            "probe_type": ["SYN", "FIN", "ACK", "XMAS", "NULL"],  # 探测方式
            "time_window": [0, 23]    # 时间窗口 (小时)
        }
        
        # 初始化变量
        self.scan_start_time = time.time()
        self.scanned_ports = set()
        self.response_ports = set()
        self.high_risk_ports = {21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3306, 3389, 5432, 8080}
        
        logger.info(f"扫描环境已初始化，目标IP: {self.target_ips}, 目标端口数: {self.total_ports}")
    
    def reset(self) -> Dict[str, Any]:
        """
        重置环境到初始状态
        
        :return: 初始状态
        """
        self.state = {
            "scan_progress": 0.0,
            "response_rate": 0.0,
            "avg_response_time": 0.0,
            "anomaly_ratio": 0.0,
            "cpu_usage": 0.0,
            "bandwidth_usage": 0.0,
            "intercept_count": 0,
            "high_risk_ports_found": 0,
            "vulnerabilities_found": 0
        }
        
        self.scan_start_time = time.time()
        self.scanned_ports = set()
        self.response_ports = set()
        
        logger.info("扫描环境已重置")
        return self.state
    
    def step(self, action: Dict[str, Any]) -> Tuple[Dict[str, Any], float, bool, Dict[str, Any]]:
        """
        执行动作并返回新状态、奖励、是否完成和额外信息
        
        :param action: 动作
        :return: (新状态, 奖励, 是否完成, 额外信息)
        """
        try:
            # 执行扫描动作
            scan_result = self._execute_scan_action(action)
            
            # 更新状态
            self._update_state(scan_result)
            
            # 计算奖励
            reward = self._calculate_reward(action, scan_result)
            
            # 检查是否完成
            done = self.state["scan_progress"] >= 1.0
            
            # 额外信息
            info = {
                "scanned_ports": len(self.scanned_ports),
                "response_ports": len(self.response_ports),
                "time_elapsed": time.time() - self.scan_start_time
            }
            
            return self.state, reward, done, info
            
        except Exception as e:
            logger.error(f"执行动作失败: {str(e)}")
            raise
    
    def _execute_scan_action(self, action: Dict[str, Any]) -> Dict[str, Any]:
        """
        执行扫描动作
        
        :param action: 动作
        :return: 扫描结果
        """
        # 模拟扫描过程
        scan_rate = action.get("scan_rate", 100)
        port_order = action.get("port_order", "random")
        probe_type = action.get("probe_type", "SYN")
        time_window = action.get("time_window", time.localtime().tm_hour)
        
        # 选择要扫描的端口
        ports_to_scan = self._select_ports_to_scan(port_order, scan_rate)
        
        # 模拟扫描结果
        scan_result = {
            "scanned_ports": ports_to_scan,
            "response_ports": [],
            "avg_response_time": random.uniform(10, 1000),  # 模拟响应时间
            "anomaly_count": random.randint(0, len(ports_to_scan) // 10),  # 10% 异常包率
            "intercepted": random.random() < 0.05,  # 5% 被拦截概率
            "vulnerabilities_found": random.randint(0, len(ports_to_scan) // 20)  # 5% 漏洞发现率
        }
        
        # 模拟响应端口
        for port in ports_to_scan:
            if random.random() < 0.3:  # 30% 响应率
                scan_result["response_ports"].append(port)
        
        return scan_result
    
    def _select_ports_to_scan(self, port_order: str, scan_rate: int) -> list:
        """
        选择要扫描的端口
        
        :param port_order: 端口扫描顺序
        :param scan_rate: 扫描速率
        :return: 要扫描的端口列表
        """
        # 计算本次扫描的端口数量
        ports_remaining = self.total_ports - len(self.scanned_ports)
        num_ports = min(scan_rate, ports_remaining)
        
        if num_ports <= 0:
            return []
        
        # 根据端口顺序选择端口
        if port_order == "random":
            # 随机选择未扫描的端口
            available_ports = list(set(self.target_ports) - self.scanned_ports)
            selected_ports = random.sample(available_ports, num_ports)
        elif port_order == "topological":
            # 拓扑顺序（模拟）
            available_ports = list(set(self.target_ports) - self.scanned_ports)
            selected_ports = sorted(available_ports)[:num_ports]
        elif port_order == "sequential":
            # 顺序扫描
            available_ports = list(set(self.target_ports) - self.scanned_ports)
            selected_ports = sorted(available_ports)[:num_ports]
        else:
            # 默认随机
            available_ports = list(set(self.target_ports) - self.scanned_ports)
            selected_ports = random.sample(available_ports, num_ports)
        
        return selected_ports
    
    def _update_state(self, scan_result: Dict[str, Any]) -> None:
        """
        更新环境状态
        
        :param scan_result: 扫描结果
        """
        # 更新扫描进度
        self.scanned_ports.update(scan_result["scanned_ports"])
        self.state["scan_progress"] = len(self.scanned_ports) / self.total_ports
        
        # 更新响应端口
        self.response_ports.update(scan_result["response_ports"])
        self.state["response_rate"] = len(self.response_ports) / len(self.scanned_ports) if self.scanned_ports else 0.0
        
        # 更新平均响应时间
        self.state["avg_response_time"] = scan_result["avg_response_time"]
        
        # 更新异常包比例
        if len(scan_result["scanned_ports"]) > 0:
            self.state["anomaly_ratio"] = scan_result["anomaly_count"] / len(scan_result["scanned_ports"])
        
        # 更新被拦截次数
        if scan_result["intercepted"]:
            self.state["intercept_count"] += 1
        
        # 更新高危端口发现数量
        high_risk_found = len(self.response_ports.intersection(self.high_risk_ports))
        self.state["high_risk_ports_found"] = high_risk_found
        
        # 更新漏洞发现数量
        self.state["vulnerabilities_found"] += scan_result["vulnerabilities_found"]
        
        # 模拟资源消耗
        self.state["cpu_usage"] = random.uniform(0.1, 0.8)
        self.state["bandwidth_usage"] = random.uniform(0.1, 0.9)
    
    def _calculate_reward(self, action: Dict[str, Any], scan_result: Dict[str, Any]) -> float:
        """
        计算奖励
        
        :param action: 动作
        :param scan_result: 扫描结果
        :return: 奖励值
        """
        reward = 0.0
        
        # 正向奖励
        # 发现高危端口
        high_risk_found = len(set(scan_result["response_ports"]).intersection(self.high_risk_ports))
        reward += high_risk_found * 10
        
        # 发现漏洞
        reward += scan_result["vulnerabilities_found"] * 20
        
        # 低拦截率
        if not scan_result["intercepted"]:
            reward += 5
        
        # 扫描进度
        reward += len(scan_result["scanned_ports"]) * 0.1
        
        # 负向惩罚
        # 被防火墙拦截
        if scan_result["intercepted"]:
            reward -= 15
        
        # 资源过载
        if self.state["cpu_usage"] > 0.8:
            reward -= 8
        if self.state["bandwidth_usage"] > 0.9:
            reward -= 8
        
        # 异常包比例过高
        if self.state["anomaly_ratio"] > 0.2:
            reward -= 5
        
        return reward
    
    def get_state(self) -> Dict[str, Any]:
        """
        获取当前状态
        
        :return: 当前状态
        """
        return self.state.copy()
    
    def get_action_space(self) -> Dict[str, Any]:
        """
        获取动作空间
        
        :return: 动作空间
        """
        return self.action_space.copy()
