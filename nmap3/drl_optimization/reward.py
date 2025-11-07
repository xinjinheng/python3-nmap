# -*- coding: utf-8 -*-
"""
奖励函数模块 - 设计多层级奖励机制
"""

import logging
from typing import Dict, Any, Tuple

logger = logging.getLogger(__name__)

class RewardFunction:
    def __init__(self, network_type: str = "enterprise"):
        """
        初始化奖励函数
        
        :param network_type: 目标网络类型 (enterprise/iot/industrial/cloud)
        """
        self.network_type = network_type
        self.weights = self._get_network_specific_weights()
    
    def _get_network_specific_weights(self) -> Dict[str, float]:
        """
        获取网络类型特定的权重
        
        :return: 权重字典
        """
        # 默认权重
        weights = {
            "high_risk_port": 10.0,
            "vulnerability_found": 20.0,
            "low_intercept_rate": 5.0,
            "scan_progress": 0.1,
            "repeated_scan": -3.0,
            "intercepted": -15.0,
            "resource_overload": -8.0,
            "anomaly_ratio_high": -5.0
        }
        
        # 根据网络类型调整权重
        if self.network_type == "iot":
            # IoT网络对资源消耗更敏感
            weights["resource_overload"] = -12.0
            weights["low_intercept_rate"] = 8.0
        elif self.network_type == "industrial":
            # 工控网络对稳定性要求高
            weights["resource_overload"] = -15.0
            weights["intercepted"] = -20.0
            weights["vulnerability_found"] = 25.0
        elif self.network_type == "cloud":
            # 云网络对扫描效率要求高
            weights["scan_progress"] = 0.2
            weights["high_risk_port"] = 12.0
        elif self.network_type == "enterprise":
            # 企业网络平衡各项指标
            pass
        
        return weights
    
    def calculate_reward(self, state: Dict[str, Any], action: Dict[str, Any], scan_result: Dict[str, Any]) -> float:
        """
        计算奖励
        
        :param state: 当前状态
        :param action: 动作
        :param scan_result: 扫描结果
        :return: 奖励值
        """
        reward = 0.0
        
        # 正向奖励
        
        # 发现高危端口
        high_risk_found = scan_result.get("high_risk_ports_found", 0)
        reward += high_risk_found * self.weights["high_risk_port"]
        
        # 发现漏洞
        vulnerabilities_found = scan_result.get("vulnerabilities_found", 0)
        reward += vulnerabilities_found * self.weights["vulnerability_found"]
        
        # 低拦截率
        if not scan_result.get("intercepted", False):
            reward += self.weights["low_intercept_rate"]
        
        # 扫描进度
        scanned_ports = len(scan_result.get("scanned_ports", []))
        reward += scanned_ports * self.weights["scan_progress"]
        
        # 负向惩罚
        
        # 被防火墙拦截
        if scan_result.get("intercepted", False):
            reward += self.weights["intercepted"]
        
        # 资源过载
        if state["cpu_usage"] > 0.8 or state["bandwidth_usage"] > 0.9:
            reward += self.weights["resource_overload"]
        
        # 异常包比例过高
        if state["anomaly_ratio"] > 0.2:
            reward += self.weights["anomaly_ratio_high"]
        
        # 重复扫描
        if scan_result.get("repeated_scan", False):
            reward += self.weights["repeated_scan"]
        
        return reward
    
    def update_weights(self, new_weights: Dict[str, float]) -> None:
        """
        更新权重
        
        :param new_weights: 新的权重字典
        """
        self.weights.update(new_weights)
        logger.info(f"奖励函数权重已更新: {self.weights}")
    
    def get_weights(self) -> Dict[str, float]:
        """
        获取当前权重
        
        :return: 当前权重字典
        """
        return self.weights.copy()
    
    def adapt_to_network_type(self, network_type: str) -> None:
        """
        适应不同的网络类型
        
        :param network_type: 目标网络类型
        """
        self.network_type = network_type
        self.weights = self._get_network_specific_weights()
        logger.info(f"奖励函数已适应网络类型: {network_type}")
