from sqlalchemy import Column, BigInteger, String, Boolean, DateTime, ForeignKey, Text, Integer, Double, Table
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
from app.database import Base

provider_category_association = Table(
    'provider_category',
    Base.metadata,
    Column('provider_id', BigInteger, ForeignKey('provider.id', ondelete='CASCADE'), primary_key=True),
    Column('category_id', BigInteger, ForeignKey('service_category.id', ondelete='CASCADE'), primary_key=True)
)

class ServiceCategory(Base):
    __tablename__ = "service_category"
    
    id = Column(BigInteger, primary_key=True, autoincrement=True)
    name = Column(String(100), unique=True, nullable=False)
    
    providers = relationship(
        "Provider",
        secondary=provider_category_association,
        back_populates="categories"
    )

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
    
    categories = relationship(
        "ServiceCategory",
        secondary=provider_category_association,
        back_populates="providers"
    )
    
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())
    
    user = relationship("User", back_populates="provider_profile")
    
    def get_service_categories_list(self):
        if not self.categories:
            return []
        return [cat.name for cat in self.categories]