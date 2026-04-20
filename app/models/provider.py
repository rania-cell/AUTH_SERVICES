from sqlalchemy import Column, BigInteger, String, Boolean, DateTime, ForeignKey, Text, Integer, Double
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
from app.database import Base

class Provider(Base):
    __tablename__ = "provider"
    
    id = Column(BigInteger, primary_key=True, autoincrement=True)
    user_id = Column(BigInteger, ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False)
    
    first_name = Column(String(100))
    last_name = Column(String(100))
    phone = Column(String(50))
    bio = Column(Text)
    profile_image_url = Column(Text)
    
    is_verified = Column(Boolean, default=True)
    experience_years = Column(Integer)
    rating_average = Column(Double, default=0.0)
    trust_score = Column(Double, default=0.0)
    rating_count = Column(Integer, default=0)
    status = Column(String(20), default='ACTIVE')
    
    is_available = Column(Boolean, default=True)
    service_categories = Column(Text, default='')
    documents = Column(Text)
    
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())
    
    user = relationship("User", back_populates="provider_profile")
    
    def get_service_categories_list(self):
        if not self.service_categories:
            return []
        return [x.strip() for x in self.service_categories.split(',') if x.strip()]
    
    def set_service_categories_list(self, categories_list):
        if isinstance(categories_list, list):
            self.service_categories = ','.join(str(x).upper().strip() for x in categories_list if x)
        else:
            self.service_categories = str(categories_list).upper().strip()