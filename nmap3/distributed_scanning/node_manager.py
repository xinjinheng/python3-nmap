# -*- coding: utf-8 -*-
"""
节点管理模块 - 管理扫描节点的注册、状态和信誉
"""

import logging
import hashlib
import time
from typing import Dict, Any, List

logger = logging.getLogger(__name__)

class NodeManager:
    def __init__(self):
        """
        初始化节点管理器
        """
        self.nodes = {}  # 节点信息 {node_id: node_info}
        self.node_reputations = {}  # 节点信誉 {node_id: reputation_score}
        self.node_status = {}  # 节点状态 {node_id: status}
        self.node_tasks = {}  # 节点任务历史 {node_id: [task_history]}
    
    def register_node(self, node_info: Dict[str, Any]) -> str:
        """
        注册新节点
        
        :param node_info: 节点信息
        :return: 节点ID
        """
        try:
            # 生成节点ID
            node_hash = hashlib.sha256(json.dumps(node_info, sort_keys=True).encode()).hexdigest()
            node_id = node_hash[:16]
            
            # 验证节点信息完整性
            required_fields = ["name", "ip_address", "port", "capabilities", "public_key"]
            for field in required_fields:
                if field not in node_info:
                    raise ValueError(f"缺少必要字段: {field}")
            
            # 初始化节点信息
            node = {
                "node_id": node_id,
                "name": node_info["name"],
                "ip_address": node_info["ip_address"],
                "port": node_info["port"],
                "capabilities": node_info["capabilities"],
                "public_key": node_info["public_key"],
                "status": "online",
                "last_seen": time.time(),
                "registered_time": time.time(),
                "reputation": 100.0  # 初始信誉值
            }
            
            # 存储节点信息
            self.nodes[node_id] = node
            self.node_reputations[node_id] = 100.0
            self.node_status[node_id] = "online"
            self.node_tasks[node_id] = []
            
            logger.info(f"节点注册成功: {node_id} ({node_info['name']})")
            return node_id
            
        except Exception as e:
            logger.error(f"节点注册失败: {str(e)}")
            raise
    
    def update_node_status(self, node_id: str, status: Dict[str, Any]) -> bool:
        """
        更新节点状态
        
        :param node_id: 节点ID
        :param status: 节点状态信息
        :return: 更新是否成功
        """
        try:
            if node_id not in self.nodes:
                raise ValueError(f"节点不存在: {node_id}")
            
            # 更新节点状态
            self.node_status[node_id] = status.get("status", "online")
            self.nodes[node_id]["last_seen"] = time.time()
            
            # 记录状态信息
            status_info = {
                "timestamp": time.time(),
                "status": status.get("status", "online"),
                "cpu_usage": status.get("cpu_usage", 0.0),
                "bandwidth_usage": status.get("bandwidth_usage", 0.0),
                "memory_usage": status.get("memory_usage", 0.0),
                "active_tasks": status.get("active_tasks", 0)
            }
            
            logger.info(f"节点状态更新成功: {node_id}")
            return True
            
        except Exception as e:
            logger.error(f"节点状态更新失败: {str(e)}")
            return False
    
    def get_node_info(self, node_id: str) -> Dict[str, Any]:
        """
        获取节点信息
        
        :param node_id: 节点ID
        :return: 节点信息
        """
        try:
            if node_id not in self.nodes:
                raise ValueError(f"节点不存在: {node_id}")
            
            return self.nodes[node_id].copy()
            
        except Exception as e:
            logger.error(f"获取节点信息失败: {str(e)}")
            raise
    
    def get_all_nodes(self) -> List[Dict[str, Any]]:
        """
        获取所有节点信息
        
        :return: 节点信息列表
        """
        try:
            return list(self.nodes.values())
            
        except Exception as e:
            logger.error(f"获取所有节点信息失败: {str(e)}")
            raise
    
    def get_available_nodes(self) -> List[Dict[str, Any]]:
        """
        获取可用节点信息
        
        :return: 可用节点信息列表
        """
        try:
            available_nodes = []
            for node_id, node in self.nodes.items():
                if self.node_status.get(node_id, "offline") == "online":
                    available_nodes.append(node)
            
            return available_nodes
            
        except Exception as e:
            logger.error(f"获取可用节点信息失败: {str(e)}")
            raise
    
    def update_node_reputation(self, node_id: str, task_result: Dict[str, Any]) -> float:
        """
        更新节点信誉
        
        :param node_id: 节点ID
        :param task_result: 任务结果信息
        :return: 新的信誉值
        """
        try:
            if node_id not in self.nodes:
                raise ValueError(f"节点不存在: {node_id}")
            
            # 获取当前信誉值
            current_reputation = self.node_reputations[node_id]
            
            # 计算信誉变化
            reputation_change = 0.0
            
            # 根据任务结果调整信誉
            if task_result.get("status") == "success":
                # 任务成功，增加信誉
                reputation_change += 5.0
                
                # 根据结果质量调整
                if task_result.get("quality_score", 0) > 80:
                    reputation_change += 3.0
            else:
                # 任务失败，减少信誉
                reputation_change -= 10.0
                
                # 如果是恶意行为，大幅减少信誉
                if task_result.get("is_malicious", False):
                    reputation_change -= 50.0
            
            # 更新信誉值，确保在0-200之间
            new_reputation = max(0.0, min(200.0, current_reputation + reputation_change))
            self.node_reputations[node_id] = new_reputation
            self.nodes[node_id]["reputation"] = new_reputation
            
            # 记录信誉变化
            reputation_history = {
                "timestamp": time.time(),
                "change": reputation_change,
                "new_reputation": new_reputation,
                "reason": task_result.get("reason", "task_result")
            }
            
            logger.info(f"节点信誉更新成功: {node_id} -> {new_reputation}")
            return new_reputation
            
        except Exception as e:
            logger.error(f"节点信誉更新失败: {str(e)}")
            raise
    
    def mark_node_offline(self, node_id: str) -> bool:
        """
        标记节点为离线
        
        :param node_id: 节点ID
        :return: 标记是否成功
        """
        try:
            if node_id not in self.nodes:
                raise ValueError(f"节点不存在: {node_id}")
            
            self.node_status[node_id] = "offline"
            self.nodes[node_id]["status"] = "offline"
            self.nodes[node_id]["last_seen"] = time.time()
            
            logger.info(f"节点标记为离线: {node_id}")
            return True
            
        except Exception as e:
            logger.error(f"标记节点离线失败: {str(e)}")
            return False
    
    def remove_node(self, node_id: str) -> bool:
        """
        移除节点
        
        :param node_id: 节点ID
        :return: 移除是否成功
        """
        try:
            if node_id not in self.nodes:
                raise ValueError(f"节点不存在: {node_id}")
            
            # 移除节点信息
            del self.nodes[node_id]
            del self.node_reputations[node_id]
            del self.node_status[node_id]
            del self.node_tasks[node_id]
            
            logger.info(f"节点移除成功: {node_id}")
            return True
            
        except Exception as e:
            logger.error(f"节点移除失败: {str(e)}")
            return False
