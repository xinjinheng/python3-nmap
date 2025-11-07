# -*- coding: utf-8 -*-
"""
模型训练模块 - 实现DRL模型的训练和增量学习
"""

import logging
import numpy as np
import torch
from typing import Dict, Any, Tuple, List
from .environment import ScanEnvironment
from .agent import DDPGAgent
from .reward import RewardFunction

logger = logging.getLogger(__name__)

class ModelTrainer:
    def __init__(self, config: Dict[str, Any]):
        """
        初始化模型训练器
        
        :param config: 配置参数
        """
        self.config = config
        self.env = None
        self.agent = None
        self.reward_function = None
        
        # 训练统计信息
        self.stats = {
            "episodes": 0,
            "total_reward": 0.0,
            "average_reward": 0.0,
            "best_reward": -float("inf"),
            "total_steps": 0,
            "intercept_count": 0,
            "high_risk_ports_found": 0,
            "vulnerabilities_found": 0
        }
    
    def setup(self, target_network: Dict[str, Any], network_type: str = "enterprise") -> None:
        """
        设置训练环境
        
        :param target_network: 目标网络信息
        :param network_type: 网络类型
        """
        # 创建环境
        self.env = ScanEnvironment(target_network)
        
        # 创建奖励函数
        self.reward_function = RewardFunction(network_type)
        
        # 创建智能体
        state_dim = 9  # 状态维度
        action_dim = 4  # 动作维度
        self.agent = DDPGAgent(state_dim, action_dim, self.config)
        
        logger.info("训练环境已设置完成")
    
    def train(self, num_episodes: int, max_steps: int = 1000) -> Dict[str, Any]:
        """
        训练模型
        
        :param num_episodes: 训练回合数
        :param max_steps: 每回合最大步数
        :return: 训练统计信息
        """
        logger.info(f"开始训练，回合数: {num_episodes}, 每回合最大步数: {max_steps}")
        
        episode_rewards = []
        
        for episode in range(num_episodes):
            # 重置环境
            state = self.env.reset()
            self.agent.noise.reset()
            episode_reward = 0.0
            done = False
            step_count = 0
            
            while not done and step_count < max_steps:
                # 选择动作
                action = self.agent.act(self.agent._state_to_array(state))
                
                # 执行动作
                next_state, reward, done, info = self.env.step(action)
                
                # 更新智能体
                self.agent.step(state, action, reward, next_state, done)
                
                # 更新统计信息
                episode_reward += reward
                state = next_state
                step_count += 1
                
                # 增量学习（每100步更新一次）
                if step_count % 100 == 0:
                    logger.info(f"回合 {episode+1}, 步数 {step_count}, 奖励 {episode_reward:.2f}")
            
            # 保存回合奖励
            episode_rewards.append(episode_reward)
            
            # 更新统计信息
            self.stats["episodes"] += 1
            self.stats["total_reward"] += episode_reward
            self.stats["average_reward"] = self.stats["total_reward"] / self.stats["episodes"]
            self.stats["total_steps"] += step_count
            
            # 更新最佳奖励
            if episode_reward > self.stats["best_reward"]:
                self.stats["best_reward"] = episode_reward
                self.agent.save_model(self.config["model_save_path"])
                logger.info(f"新的最佳奖励: {episode_reward:.2f}, 模型已保存")
            
            logger.info(f"回合 {episode+1} 完成，奖励: {episode_reward:.2f}, 平均奖励: {self.stats["average_reward"]:.2f}")
        
        logger.info("训练完成")
        return self.stats
    
    def incremental_learn(self, num_steps: int) -> Dict[str, Any]:
        """
        增量学习
        
        :param num_steps: 增量学习步数
        :return: 学习统计信息
        """
        logger.info(f"开始增量学习，步数: {num_steps}")
        
        state = self.env.get_state()
        incremental_reward = 0.0
        step_count = 0
        
        while step_count < num_steps:
            # 选择动作
            action = self.agent.act(self.agent._state_to_array(state))
            
            # 执行动作
            next_state, reward, done, info = self.env.step(action)
            
            # 更新智能体
            self.agent.step(state, action, reward, next_state, done)
            
            # 更新统计信息
            incremental_reward += reward
            state = next_state
            step_count += 1
            
            if done:
                state = self.env.reset()
        
        logger.info(f"增量学习完成，奖励: {incremental_reward:.2f}")
        
        return {
            "incremental_reward": incremental_reward,
            "steps": step_count
        }
    
    def evaluate(self, num_episodes: int, max_steps: int = 1000) -> Dict[str, Any]:
        """
        评估模型
        
        :param num_episodes: 评估回合数
        :param max_steps: 每回合最大步数
        :return: 评估结果
        """
        logger.info(f"开始评估模型，回合数: {num_episodes}, 每回合最大步数: {max_steps}")
        
        evaluation_results = {
            "average_reward": 0.0,
            "average_steps": 0.0,
            "average_scan_progress": 0.0,
            "average_high_risk_ports": 0.0,
            "average_vulnerabilities": 0.0,
            "intercept_rate": 0.0
        }
        
        total_reward = 0.0
        total_steps = 0
        total_scan_progress = 0.0
        total_high_risk_ports = 0
        total_vulnerabilities = 0
        total_intercepts = 0
        
        for episode in range(num_episodes):
            state = self.env.reset()
            episode_reward = 0.0
            step_count = 0
            done = False
            episode_intercepts = 0
            
            while not done and step_count < max_steps:
                # 选择动作（不添加噪声）
                action = self.agent.act(self.agent._state_to_array(state), add_noise=False)
                
                # 执行动作
                next_state, reward, done, info = self.env.step(action)
                
                # 更新统计信息
                episode_reward += reward
                state = next_state
                step_count += 1
                
                if info.get("intercepted", False):
                    episode_intercepts += 1
            
            # 收集评估数据
            total_reward += episode_reward
            total_steps += step_count
            total_scan_progress += state["scan_progress"]
            total_high_risk_ports += state["high_risk_ports_found"]
            total_vulnerabilities += state["vulnerabilities_found"]
            total_intercepts += episode_intercepts
        
        # 计算平均值
        evaluation_results["average_reward"] = total_reward / num_episodes
        evaluation_results["average_steps"] = total_steps / num_episodes
        evaluation_results["average_scan_progress"] = total_scan_progress / num_episodes
        evaluation_results["average_high_risk_ports"] = total_high_risk_ports / num_episodes
        evaluation_results["average_vulnerabilities"] = total_vulnerabilities / num_episodes
        evaluation_results["intercept_rate"] = total_intercepts / total_steps
        
        logger.info(f"模型评估完成，平均奖励: {evaluation_results['average_reward']:.2f}")
        
        return evaluation_results
    
    def save_model(self, filename: str) -> None:
        """
        保存模型
        
        :param filename: 文件名
        """
        self.agent.save_model(filename)
        logger.info(f"模型已保存到: {filename}")
    
    def load_model(self, filename: str) -> None:
        """
        加载模型
        
        :param filename: 文件名
        """
        self.agent.load_model(filename)
        logger.info(f"模型已从: {filename} 加载")
    
    def get_stats(self) -> Dict[str, Any]:
        """
        获取训练统计信息
        
        :return: 统计信息
        """
        return self.stats.copy()
