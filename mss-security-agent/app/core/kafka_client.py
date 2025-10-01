"""
""""""
MSS智能安全运营Agent - Kafka客户端模块
封装Kafka生产者和消费者的核心功能，支持双集群架构
"""

import json
import asyncio
from typing import Dict, Any, Optional, Callable, List
from datetime import datetime
import logging

from confluent_kafka import Consumer, Producer, KafkaError, KafkaException
from confluent_kafka.admin import AdminClient, NewTopic

from app.core.config import settings
from app.core.logger import kafka_logger


class KafkaConsumerWrapper:
    """Kafka消费者封装类"""
    
    def __init__(self, config: Dict[str, Any], topics: List[str]):
        """
        初始化Kafka消费者
        
        Args:
            config: Kafka配置字典
            topics: 订阅的主题列表
        """
        self.config = config
        self.topics = topics
        self.consumer = None
        self.running = False
        self.logger = logging.getLogger(__name__)
    
    def create_consumer(self) -> Consumer:
        """创建Kafka消费者实例"""
        try:
            consumer = Consumer(self.config)
            self.logger.info(f"Kafka消费者创建成功，配置: {self.config}")
            return consumer
        except Exception as e:
            self.logger.error(f"创建Kafka消费者失败: {e}")
            raise
    
    def start(self) -> None:
        """启动消费者"""
        if self.consumer is None:
            self.consumer = self.create_consumer()
        
        try:
            self.consumer.subscribe(self.topics)
            self.running = True
            
            kafka_logger.log_consumer_start(
                topic=','.join(self.topics),
                group_id=self.config.get('group.id', 'unknown')
            )
            
            self.logger.info(f"Kafka消费者已启动，监听主题: {self.topics}")
            
        except Exception as e:
            self.logger.error(f"启动Kafka消费者失败: {e}")
            raise
    
    def stop(self) -> None:
        """停止消费者"""
        self.running = False
        if self.consumer:
            try:
                self.consumer.close()
                self.logger.info("Kafka消费者已停止")
            except Exception as e:
                self.logger.error(f"停止Kafka消费者失败: {e}")
    
    def poll_message(self, timeout: float = 1.0) -> Optional[Dict[str, Any]]:
        """
        轮询消息
        
        Args:
            timeout: 超时时间（秒）
            
        Returns:
            消息字典或None
        """
        if not self.consumer or not self.running:
            return None
        
        try:
            msg = self.consumer.poll(timeout=timeout)
            
            if msg is None:
                return None
            
            if msg.error():
                if msg.error().code() == KafkaError._PARTITION_EOF:
                    return None
                else:
                    kafka_logger.log_consumer_error(
                        error=str(msg.error()),
                        topic=msg.topic()
                    )
                    raise KafkaException(msg.error())
            
            # 解析消息
            try:
                message_data = json.loads(msg.value().decode('utf-8'))
                
                # 记录消息接收
                kafka_logger.log_message_received(
                    topic=msg.topic(),
                    partition=msg.partition(),
                    offset=msg.offset(),
                    message_size=len(msg.value())
                )
                
                return {
                    'data': message_data,
                    'metadata': {
                        'topic': msg.topic(),
                        'partition': msg.partition(),
                        'offset': msg.offset(),
                        'timestamp': msg.timestamp(),
                        'key': msg.key().decode('utf-8') if msg.key() else None
                    }
                }
                
            except json.JSONDecodeError as e:
                self.logger.error(f"解析Kafka消息JSON失败: {e}")
                return None
            except UnicodeDecodeError as e:
                self.logger.error(f"解码Kafka消息失败: {e}")
                return None
                
        except Exception as e:
            self.logger.error(f"轮询Kafka消息失败: {e}")
            raise
    
    def commit(self, message_metadata: Dict[str, Any] = None) -> None:
        """
        提交偏移量
        
        Args:
            message_metadata: 消息元数据（可选）
        """
        if self.consumer:
            try:
                if message_metadata:
                    # 提交特定消息的偏移量
                    from confluent_kafka import TopicPartition
                    tp = TopicPartition(
                        topic=message_metadata['topic'],
                        partition=message_metadata['partition'],
                        offset=message_metadata['offset'] + 1
                    )
                    self.consumer.commit(offsets=[tp])
                else:
                    # 提交当前偏移量
                    self.consumer.commit()
                    
            except Exception as e:
                self.logger.error(f"提交Kafka偏移量失败: {e}")


class KafkaProducerWrapper:
    """Kafka生产者封装类"""
    
    def __init__(self, config: Dict[str, Any]):
        """
        初始化Kafka生产者
        
        Args:
            config: Kafka配置字典
        """
        self.config = config
        self.producer = None
        self.logger = logging.getLogger(__name__)
    
    def create_producer(self) -> Producer:
        """创建Kafka生产者实例"""
        try:
            producer = Producer(self.config)
            self.logger.info(f"Kafka生产者创建成功")
            return producer
        except Exception as e:
            self.logger.error(f"创建Kafka生产者失败: {e}")
            raise
    
    def start(self) -> None:
        """启动生产者"""
        if self.producer is None:
            self.producer = self.create_producer()
        self.logger.info("Kafka生产者已启动")
    
    def stop(self) -> None:
        """停止生产者"""
        if self.producer:
            try:
                self.producer.flush()  # 确保所有消息发送完成
                self.logger.info("Kafka生产者已停止")
            except Exception as e:
                self.logger.error(f"停止Kafka生产者失败: {e}")
    
    def send_message(self, topic: str, message: Dict[str, Any], 
                    key: str = None, callback: Callable = None) -> None:
        """
        发送消息
        
        Args:
            topic: 目标主题
            message: 消息内容
            key: 消息键（可选）
            callback: 发送回调（可选）
        """
        if not self.producer:
            self.start()
        
        try:
            # 序列化消息
            message_bytes = json.dumps(message, ensure_ascii=False).encode('utf-8')
            key_bytes = key.encode('utf-8') if key else None
            
            # 默认回调
            def default_callback(err, msg):
                if err:
                    self.logger.error(f"发送消息失败: {err}")
                else:
                    self.logger.debug(
                        f"消息发送成功: {msg.topic()}[{msg.partition()}]@{msg.offset()}"
                    )
            
            # 发送消息
            self.producer.produce(
                topic=topic,
                key=key_bytes,
                value=message_bytes,
                on_delivery=callback or default_callback
            )
            
            # 触发消息发送
            self.producer.poll(0)
            
        except Exception as e:
            self.logger.error(f"发送Kafka消息失败: {e}")
            raise
    
    def flush(self, timeout: float = 10.0) -> None:
        """
        刷新生产者，确保所有消息发送完成
        
        Args:
            timeout: 超时时间（秒）
        """
        if self.producer:
            remaining = self.producer.flush(timeout)
            if remaining > 0:
                self.logger.warning(f"刷新超时，还有{remaining}条消息未发送")


class KafkaClientManager:
    """Kafka客户端管理器"""
    
    def __init__(self):
        self.consumers: Dict[str, KafkaConsumerWrapper] = {}
        self.producers: Dict[str, KafkaProducerWrapper] = {}
        self.logger = logging.getLogger(__name__)
    
    def create_consumer(self, name: str, topics: List[str], 
                       config: Dict[str, Any] = None) -> KafkaConsumerWrapper:
        """
        创建消费者
        
        Args:
            name: 消费者名称
            topics: 订阅主题列表
            config: 自定义配置（可选）
            
        Returns:
            消费者实例
        """
        if config is None:
            config = settings.get_kafka_consumer_config()
        
        consumer = KafkaConsumerWrapper(config, topics)
        self.consumers[name] = consumer
        
        self.logger.info(f"创建消费者: {name}, 主题: {topics}")
        return consumer
    
    def create_producer(self, name: str, 
                       config: Dict[str, Any] = None) -> KafkaProducerWrapper:
        """
        创建生产者
        
        Args:
            name: 生产者名称
            config: 自定义配置（可选）
            
        Returns:
            生产者实例
        """
        if config is None:
            config = settings.get_kafka_producer_config()
        
        producer = KafkaProducerWrapper(config)
        self.producers[name] = producer
        
        self.logger.info(f"创建生产者: {name}")
        return producer
    
    def get_consumer(self, name: str) -> Optional[KafkaConsumerWrapper]:
        """获取消费者实例"""
        return self.consumers.get(name)
    
    def get_producer(self, name: str) -> Optional[KafkaProducerWrapper]:
        """获取生产者实例"""
        return self.producers.get(name)
    
    def start_all_consumers(self) -> None:
        """启动所有消费者"""
        for name, consumer in self.consumers.items():
            try:
                consumer.start()
                self.logger.info(f"启动消费者: {name}")
            except Exception as e:
                self.logger.error(f"启动消费者{name}失败: {e}")
    
    def start_all_producers(self) -> None:
        """启动所有生产者"""
        for name, producer in self.producers.items():
            try:
                producer.start()
                self.logger.info(f"启动生产者: {name}")
            except Exception as e:
                self.logger.error(f"启动生产者{name}失败: {e}")
    
    def stop_all(self) -> None:
        """停止所有客户端"""
        # 停止消费者
        for name, consumer in self.consumers.items():
            try:
                consumer.stop()
                self.logger.info(f"停止消费者: {name}")
            except Exception as e:
                self.logger.error(f"停止消费者{name}失败: {e}")
        
        # 停止生产者
        for name, producer in self.producers.items():
            try:
                producer.stop()
                self.logger.info(f"停止生产者: {name}")
            except Exception as e:
                self.logger.error(f"停止生产者{name}失败: {e}")


class DLQManager:
    """死信队列管理器"""
    
    def __init__(self, dlq_producer: KafkaProducerWrapper):
        self.dlq_producer = dlq_producer
        self.logger = logging.getLogger(__name__)
    
    def send_to_dlq(self, original_message: Dict[str, Any], 
                   original_metadata: Dict[str, Any], 
                   error_message: str) -> None:
        """
        发送消息到死信队列
        
        Args:
            original_message: 原始消息
            original_metadata: 原始消息元数据
            error_message: 错误信息
        """
        dlq_message = {
            "original": {
                "topic": original_metadata.get('topic'),
                "partition": original_metadata.get('partition'),
                "offset": original_metadata.get('offset'),
                "timestamp": original_metadata.get('timestamp'),
                "message": original_message
            },
            "error": {
                "message": error_message,
                "timestamp": datetime.utcnow().isoformat(),
                "agent_version": settings.app.version
            },
            "dlq_metadata": {
                "created_at": datetime.utcnow().isoformat(),
                "reason": "processing_failed"
            }
        }
        
        try:
            self.dlq_producer.send_message(
                topic=settings.kafka.dlq_topic,
                message=dlq_message,
                key=original_message.get('alert_id', 'unknown')
            )
            
            kafka_logger.log_dlq_message(
                original_topic=original_metadata.get('topic', 'unknown'),
                error=error_message,
                dlq_topic=settings.kafka.dlq_topic
            )
            
        except Exception as e:
            self.logger.error(f"发送消息到DLQ失败: {e}")


# 全局Kafka客户端管理器
kafka_manager = KafkaClientManager()


def get_kafka_manager() -> KafkaClientManager:
    """获取Kafka客户端管理器"""
    return kafka_manager


async def create_alert_consumer() -> KafkaConsumerWrapper:
    """创建告警消费者"""
    return kafka_manager.create_consumer(
        name="alert_consumer",
        topics=[settings.kafka.topic]
    )


async def create_dlq_producer() -> KafkaProducerWrapper:
    """创建DLQ生产者"""
    return kafka_manager.create_producer(name="dlq_producer")


def create_admin_client(config: Dict[str, Any] = None) -> AdminClient:
    """创建Kafka管理客户端"""
    if config is None:
        config = settings.get_kafka_producer_config()
    
    return AdminClient(config)


def create_topics_if_not_exists(topics: List[str], 
                               admin_client: AdminClient = None) -> None:
    """创建主题（如果不存在）"""
    if admin_client is None:
        admin_client = create_admin_client()
    
    # 获取现有主题
    existing_topics = admin_client.list_topics(timeout=10).topics.keys()
    
    # 创建新主题
    new_topics = []
    for topic in topics:
        if topic not in existing_topics:
            new_topic = NewTopic(topic, num_partitions=3, replication_factor=1)
            new_topics.append(new_topic)
    
    if new_topics:
        try:
            futures = admin_client.create_topics(new_topics)
            for topic, future in futures.items():
                future.result()  # 等待创建完成
                logging.getLogger(__name__).info(f"主题创建成功: {topic}")
        except Exception as e:
            logging.getLogger(__name__).error(f"创建主题失败: {e}")


# 在模块加载时初始化基础组件
def initialize_kafka_components() -> None:
    """初始化Kafka组件"""
    try:
        # 创建必要的主题
        required_topics = [
            settings.kafka.topic,
            settings.kafka.dlq_topic
        ]
        create_topics_if_not_exists(required_topics)
        
        logging.getLogger(__name__).info("Kafka组件初始化完成")
        
    except Exception as e:
        logging.getLogger(__name__).error(f"初始化Kafka组件失败: {e}")


# 在导入时初始化
initialize_kafka_components()