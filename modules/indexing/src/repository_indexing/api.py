"""FastAPI router exposing the repository diff parser."""
from typing import Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from .git_source import GitError
from .parser import DiffParser

router = APIRouter(prefix="/api/v1/diff", tags=["diff"])


class ParseRequest(BaseModel):
    repo_path: str
    base_sha: str
    head_sha: str
    repo: Optional[str] = None
    number: Optional[int] = None
    title: Optional[str] = None
    include_call_graph: bool = False
    include_data_flow: bool = False
    include_reachability: bool = False


@router.post("/parse")
def parse_diff(req: ParseRequest) -> dict:
    try:
        result = DiffParser().parse_repo(
            req.repo_path,
            req.base_sha,
            req.head_sha,
            repo=req.repo,
            number=req.number,
            title=req.title,
        )
        if req.include_call_graph or req.include_reachability:
            from .pipeline import add_call_graph
            add_call_graph(
                result, req.repo_path,
                include_reachability=req.include_reachability,
            )
        if req.include_data_flow:
            from .pipeline import add_data_flow
            add_data_flow(result, req.repo_path)
    except GitError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except (OSError, RuntimeError, ValueError) as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return result.to_dict()
