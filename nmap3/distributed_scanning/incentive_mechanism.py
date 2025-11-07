# -*- coding: utf-8 -*-
"""
激励机制模块 - 实现基于智能合约的收益分配
"""

import logging
import hashlib
import json
from typing import Dict, Any, List

logger = logging.getLogger(__name__)

class IncentiveMechanism:
    def __init__(self, blockchain_integration):
        """
        初始化激励机制
        
        :param blockchain_integration: 区块链集成实例
        """
        self.blockchain_integration = blockchain_integration
    
    def calculate_reward(self, node_id: str, task_id: str, result: Dict[str, Any]) -> float:
        """
        计算节点奖励
        
        :param node_id: 节点ID
        :param task_id: 任务ID
        :param result: 扫描结果
        :return: 奖励积分
        """
        try:
            # 获取节点信誉值
            node_info = self.blockchain_integration.get_node_info(node_id)
            reputation = node_info.get("reputation", 1.0)
            
            # 获取任务信息
            task_info = self.blockchain_integration.get_task_info(task_id)
            task_reward = task_info.get("reward", 100.0)
            task_priority = task_info.get("priority", 1)
            
            # 计算结果质量
            result_quality = self._calculate_result_quality(result)
            
            # 计算基础奖励
            base_reward = task_reward * task_priority
            
            # 根据信誉值和结果质量调整奖励
            final_reward = base_reward * reputation * result_quality
            
            # 确保奖励不低于最小值
            min_reward = task_reward * 0.5
            final_reward = max(final_reward, min_reward)
            
            return final_reward
            
        except Exception as e:
            logger.error(f"奖励计算失败: {str(e)}")
            raise
    
    def _calculate_result_quality(self, result: Dict[str, Any]) -> float:
        """
        计算结果质量
        
        :param result: 扫描结果
        :return: 结果质量 (0-1)
        """
        quality = 1.0
        
        # 检查结果完整性
        if not result.get("target"):
            quality *= 0.8
        
        if not result.get("ports"):
            quality *= 0.7
        
        # 检查结果详细程度
        num_ports = len(result.get("ports", []))
        if num_ports < 10:
            quality *= 0.8
        elif num_ports < 50:
            quality *= 0.9
        
        # 检查是否有服务信息
        if result.get("services"):
            quality *= 1.1
        
        # 检查是否有OS信息
        if result.get("os"):
            quality *= 1.1
        
        # 确保质量在0-1之间
        return max(0.1, min(1.0, quality))
    
    def distribute_rewards(self, task_id: str, results: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        分配奖励
        
        :param task_id: 任务ID
        :param results: 扫描结果列表
        :return: 奖励分配结果
        """
        try:
            # 获取任务信息
            task_info = self.blockchain_integration.get_task_info(task_id)
            total_reward = task_info.get("reward", 100.0)
            
            # 计算每个节点的奖励
            rewards = {}
            total_calculated = 0.0
            
            for result in results:
                node_id = result.get("node_id")
                if not node_id:
                    continue
                
                reward = self.calculate_reward(node_id, task_id, result)
                rewards[node_id] = reward
                total_calculated += reward
            
            # 归一化奖励，确保不超过总奖励
            if total_calculated > 0:
                scale_factor = total_reward / total_calculated
                for node_id in rewards:
                    rewards[node_id] *= scale_factor
            
            # 分配奖励到区块链
            for node_id, reward in rewards.items():
                self.blockchain_integration.update_node_reputation(node_id, reward)
            
            return {
                "status": "success",
                "message": "奖励分配完成",
                "rewards": rewards,
                "total_reward": total_reward
            }
            
        except Exception as e:
            logger.error(f"奖励分配失败: {str(e)}")
            raise
    
    def punish_malicious_node(self, node_id: str, reason: str) -> bool:
        """
        惩罚恶意节点
        
        :param node_id: 节点ID
        :param reason: 惩罚原因
        :return: 惩罚是否成功
        """
        try:
            # 获取节点当前信誉值
            node_info = self.blockchain_integration.get_node_info(node_id)
            current_reputation = node_info.get("reputation", 1.0)
            
            # 计算惩罚后的信誉值
            new_reputation = max(0.1, current_reputation * 0.5)
            
            # 更新节点信誉
            self.blockchain_integration.update_node_reputation(node_id, -current_reputation * 0.5)  # 负奖励表示惩罚
            
            logger.info(f"恶意节点 {node_id} 已被惩罚，信誉值从 {current_reputation:.2f} 降至 {new_reputation:.2f}，原因: {reason}")
            
            return True
            
        except Exception as e:
            logger.error(f"惩罚节点失败: {str(e)}")
            return False
    
    def reward_good_node(self, node_id: str, reason: str) -> bool:
        """
        奖励表现良好的节点
        
        :param node_id: 节点ID
        :param reason: 奖励原因
        :return: 奖励是否成功
        """
        try:
            # 给予额外奖励
            extra_reward = 50.0  # 额外奖励50积分
            self.blockchain_integration.update_node_reputation(node_id, extra_reward)
            
            logger.info(f"节点 {node_id} 已被奖励 {extra_reward} 积分，原因: {reason}")
            
            return True
            
        except Exception as e:
            logger.error(f"奖励节点失败: {str(e)}")
            return False
