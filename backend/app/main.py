from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import settings
from app.entitlements import get_extra_routers
from app.routers import auth, billing, cases, community, dashboard, health, ioc, kb, orgs, path

app = FastAPI(title="NornOps API", description="Threat intelligence workbench for SOC analysts")

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(health.router)
app.include_router(auth.router)
app.include_router(orgs.router)
app.include_router(dashboard.router)
app.include_router(ioc.router)
app.include_router(cases.router)
app.include_router(path.router)
app.include_router(kb.router)
app.include_router(community.router)
app.include_router(billing.router)

for extra in get_extra_routers():
    app.include_router(extra)
