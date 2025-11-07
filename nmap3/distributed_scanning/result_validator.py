# -*- coding: utf-8 -*-
"""
结果验证模块 - 实现拜占庭容错的结果一致性校验
"""

import logging
import hashlib
import json
from typing import Dict, Any, List

logger = logging.getLogger(__name__)

class ResultValidator:
    def __init__(self, threshold: float = 0.8):
        """
        初始化结果验证器
        
        :param threshold: 一致性阈值 (0-1)
        """
        self.threshold = threshold
    
    def validate_results(self, results: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        验证多个节点返回的扫描结果一致性
        
        :param results: 多个节点的扫描结果列表
        :return: 验证后的结果
        """
        try:
            if not results:
                return {"status": "error", "message": "没有结果需要验证"}
            
            # 检查结果数量
            num_results = len(results)
            if num_results < 2:
                return {"status": "warning", "message": "结果数量不足，无法进行一致性验证", "result": results[0]}
            
            # 提取核心扫描结果
            core_results = []
            for result in results:
                core = self._extract_core_result(result)
                core_results.append(core)
            
            # 计算结果相似度
            similarity_matrix = self._calculate_similarity_matrix(core_results)
            
            # 找到一致性最高的结果组
            consensus_group = self._find_consensus_group(core_results, similarity_matrix)
            
            # 检查一致性是否达到阈值
            consensus_ratio = len(consensus_group) / num_results
            if consensus_ratio >= self.threshold:
                # 计算最终结果
                final_result = self._merge_results(consensus_group)
                return {
                    "status": "success",
                    "message": "结果验证通过，达到一致性要求",
                    "result": final_result,
                    "consensus_ratio": consensus_ratio,
                    "num_results": num_results,
                    "consensus_size": len(consensus_group)
                }
            else:
                return {
                    "status": "failed",
                    "message": "结果一致性未达到阈值",
                    "consensus_ratio": consensus_ratio,
                    "num_results": num_results,
                    "threshold": self.threshold
                }
            
        except Exception as e:
            logger.error(f"结果验证失败: {str(e)}")
            raise
    
    def _extract_core_result(self, result: Dict[str, Any]) -> Dict[str, Any]:
        """
        提取核心扫描结果
        
        :param result: 完整扫描结果
        :return: 核心扫描结果
        """
        # 提取端口状态信息
        core = {
            "target": result.get("target", ""),
            "ports": result.get("ports", []),
            "services": result.get("services", []),
            "os": result.get("os", {})
        }
        
        # 简化端口信息
        simplified_ports = []
        for port in core["ports"]:
            simplified = {
                "port": port.get("port", 0),
                "state": port.get("state", ""),
                "protocol": port.get("protocol", "")
            }
            simplified_ports.append(simplified)
        core["ports"] = simplified_ports
        
        return core
    
    def _calculate_similarity(self, result1: Dict[str, Any], result2: Dict[str, Any]) -> float:
        """
        计算两个结果的相似度
        
        :param result1: 结果1
        :param result2: 结果2
        :return: 相似度 (0-1)
        """
        if result1["target"] != result2["target"]:
            return 0.0
        
        # 比较端口信息
        ports1 = set((p["port"], p["state"], p["protocol"]) for p in result1["ports"])
        ports2 = set((p["port"], p["state"], p["protocol"]) for p in result2["ports"])
        
        common_ports = ports1.intersection(ports2)
        total_ports = ports1.union(ports2)
        
        if not total_ports:
            return 1.0
        
        port_similarity = len(common_ports) / len(total_ports)
        
        return port_similarity
    
    def _calculate_similarity_matrix(self, results: List[Dict[str, Any]]) -> List[List[float]]:
        """
        计算结果相似度矩阵
        
        :param results: 结果列表
        :return: 相似度矩阵
        """
        num_results = len(results)
        matrix = [[0.0 for _ in range(num_results)] for _ in range(num_results)]
        
        for i in range(num_results):
            for j in range(num_results):
                if i == j:
                    matrix[i][j] = 1.0
                else:
                    matrix[i][j] = self._calculate_similarity(results[i], results[j])
        
        return matrix
    
    def _find_consensus_group(self, results: List[Dict[str, Any]], similarity_matrix: List[List[float]]) -> List[Dict[str, Any]]:
        """
        找到一致性最高的结果组
        
        :param results: 结果列表
        :param similarity_matrix: 相似度矩阵
        :return: 一致性最高的结果组
        """
        num_results = len(results)
        max_group = []
        max_size = 0
        
        # 遍历每个结果，找到与其相似度高于阈值的所有结果
        for i in range(num_results):
            group = []
            for j in range(num_results):
                if similarity_matrix[i][j] >= self.threshold:
                    group.append(results[j])
            
            if len(group) > max_size:
                max_size = len(group)
                max_group = group
        
        return max_group
    
    def _merge_results(self, results: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        合并多个一致的结果
        
        :param results: 一致的结果列表
        :return: 合并后的结果
        """
        if not results:
            return {}
        
        # 以第一个结果为基础
        merged = results[0].copy()
        
        # 合并端口信息
        all_ports = []
        port_dict = {}
        
        for result in results:
            for port in result["ports"]:
                key = (port["port"], port["protocol"])
                if key not in port_dict:
                    port_dict[key] = []
                port_dict[key].append(port)
        
        # 选择出现次数最多的端口状态
        merged_ports = []
        for key, port_list in port_dict.items():
            # 统计状态出现次数
            state_count = {}
            for port in port_list:
                state = port["state"]
                state_count[state] = state_count.get(state, 0) + 1
            
            # 选择出现次数最多的状态
            best_state = max(state_count.items(), key=lambda x: x[1])[0]
            
            merged_port = {
                "port": key[0],
                "protocol": key[1],
                "state": best_state
            }
            merged_ports.append(merged_port)
        
        merged["ports"] = merged_ports
        merged["consensus_merged"] = True
        
        return merged
    
    def verify_result_integrity(self, result: Dict[str, Any], expected_hash: str) -> bool:
        """
        验证结果完整性
        
        :param result: 扫描结果
        :param expected_hash: 预期哈希值
        :return: 完整性是否验证通过
        """
        try:
            # 计算结果哈希
            result_str = json.dumps(result, sort_keys=True).encode()
            result_hash = hashlib.sha256(result_str).hexdigest()
            
            return result_hash == expected_hash
            
        except Exception as e:
            logger.error(f"结果完整性验证失败: {str(e)}")
            return False
