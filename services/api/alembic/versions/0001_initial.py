"""Initial PostgreSQL Alembic Migration for AgentVault."""

revision = "0001_initial"
down_revision = None


def upgrade() -> None:
    # Tables created via SQLAlchemy Base.metadata.create_all or Alembic autogenerate against app.db.models.Base
    pass


def downgrade() -> None:
    pass
