# -*- coding: utf-8 -*-
"""
对抗样本生成模块 - 使用GAN生成对抗性扫描流量
"""

import logging
import numpy as np
import tensorflow as tf
from tensorflow.keras import layers
from typing import List, Dict, Any

logger = logging.getLogger(__name__)

class AdversarialGenerator:
    def __init__(self, input_dim: int = 100, feature_dim: int = 20):
        """
        初始化对抗样本生成器
        
        :param input_dim: 输入噪声维度
        :param feature_dim: 特征向量维度
        """
        self.input_dim = input_dim
        self.feature_dim = feature_dim
        
        # 构建生成器和判别器
        self.generator = self._build_generator()
        self.discriminator = self._build_discriminator()
        
        # 编译GAN
        self.gan = self._build_gan()
    
    def _build_generator(self) -> tf.keras.Model:
        """
        构建生成器模型
        """
        model = tf.keras.Sequential()
        model.add(layers.Dense(128, input_dim=self.input_dim, activation='relu'))
        model.add(layers.Dense(256, activation='relu'))
        model.add(layers.Dense(512, activation='relu'))
        model.add(layers.Dense(self.feature_dim, activation='tanh'))  # 输出特征向量
        return model
    
    def _build_discriminator(self) -> tf.keras.Model:
        """
        构建判别器模型
        """
        model = tf.keras.Sequential()
        model.add(layers.Dense(512, input_dim=self.feature_dim, activation='relu'))
        model.add(layers.Dense(256, activation='relu'))
        model.add(layers.Dense(128, activation='relu'))
        model.add(layers.Dense(1, activation='sigmoid'))  # 二分类输出
        
        model.compile(optimizer=tf.keras.optimizers.Adam(learning_rate=0.0002, beta_1=0.5),
                     loss='binary_crossentropy',
                     metrics=['accuracy'])
        return model
    
    def _build_gan(self) -> tf.keras.Model:
        """
        构建GAN模型
        """
        # 冻结判别器权重
        self.discriminator.trainable = False
        
        # 构建GAN
        gan_input = tf.keras.Input(shape=(self.input_dim,))
        generated_feature = self.generator(gan_input)
        gan_output = self.discriminator(generated_feature)
        
        gan = tf.keras.Model(gan_input, gan_output)
        gan.compile(optimizer=tf.keras.optimizers.Adam(learning_rate=0.0002, beta_1=0.5),
                   loss='binary_crossentropy')
        return gan
    
    def train(self, real_features: np.ndarray, epochs: int = 1000, batch_size: int = 32):
        """
        训练GAN模型
        
        :param real_features: 真实特征向量数据
        :param epochs: 训练轮数
        :param batch_size: 批量大小
        """
        try:
            for epoch in range(epochs):
                # 生成噪声数据
                noise = np.random.normal(0, 1, (batch_size, self.input_dim))
                
                # 生成对抗样本
                generated_features = self.generator.predict(noise)
                
                # 选择真实样本
                idx = np.random.randint(0, real_features.shape[0], batch_size)
                real_batch = real_features[idx]
                
                # 训练判别器
                self.discriminator.trainable = True
                d_loss_real = self.discriminator.train_on_batch(real_batch, np.ones((batch_size, 1)))
                d_loss_fake = self.discriminator.train_on_batch(generated_features, np.zeros((batch_size, 1)))
                d_loss = 0.5 * np.add(d_loss_real, d_loss_fake)
                
                # 训练生成器
                self.discriminator.trainable = False
                g_loss = self.gan.train_on_batch(noise, np.ones((batch_size, 1)))
                
                # 打印训练进度
                if epoch % 100 == 0:
                    logger.info(f"Epoch {epoch}/{epochs} - D Loss: {d_loss[0]:.4f}, D Acc: {d_loss[1]:.4f}, G Loss: {g_loss:.4f}")
            
        except Exception as e:
            logger.error(f"GAN训练失败: {str(e)}")
            raise
    
    def generate_adversarial_features(self, num_samples: int = 1) -> np.ndarray:
        """
        生成对抗性特征向量
        
        :param num_samples: 生成样本数量
        :return: 对抗性特征向量
        """
        try:
            noise = np.random.normal(0, 1, (num_samples, self.input_dim))
            adversarial_features = self.generator.predict(noise)
            return adversarial_features
            
        except Exception as e:
            logger.error(f"生成对抗样本失败: {str(e)}")
            raise
    
    def save_model(self, generator_path: str, discriminator_path: str):
        """
        保存模型
        
        :param generator_path: 生成器保存路径
        :param discriminator_path: 判别器保存路径
        """
        try:
            self.generator.save(generator_path)
            self.discriminator.save(discriminator_path)
            logger.info("模型保存成功")
            
        except Exception as e:
            logger.error(f"模型保存失败: {str(e)}")
            raise
    
    def load_model(self, generator_path: str, discriminator_path: str):
        """
        加载模型
        
        :param generator_path: 生成器加载路径
        :param discriminator_path: 判别器加载路径
        """
        try:
            self.generator = tf.keras.models.load_model(generator_path)
            self.discriminator = tf.keras.models.load_model(discriminator_path)
            logger.info("模型加载成功")
            
        except Exception as e:
            logger.error(f"模型加载失败: {str(e)}")
            raise
