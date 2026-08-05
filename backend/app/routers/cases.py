import csv
import html as html_lib
import io
import json
from typing import Literal

from fastapi import APIRouter, HTTPException, status
from fastapi.responses import Response
from sqlalchemy import select
from sqlalchemy.orm import joinedload

from app.deps import DbSession, OrgMember
from app.models import Case, CaseIOC, IOC, Note
from app.schemas import (
    CaseCreate,
    CaseIOCAddRequest,
    CaseIOCAddResponse,
    CaseIOCOut,
    CaseIOCSkipped,
    CaseNoteCreate,
    CaseNoteOut,
    CaseOut,
    CaseUpdate,
)

router = APIRouter(prefix="/orgs/{organization_id}/cases", tags=["cases"])


def _get_case_or_404(db: DbSession, organization_id: int, case_id: int) -> Case:
    case = db.scalar(
        select(Case).where(Case.id == case_id, Case.organization_id == organization_id)
    )
    if case is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Case not found")
    return case


def _case_ioc_out(link: CaseIOC) -> CaseIOCOut:
    return CaseIOCOut(
        id=link.id,
        case_id=link.case_id,
        ioc_id=link.ioc_id,
        ioc_type=link.ioc.type,
        ioc_value=link.ioc.value,
        snapshot_score=link.snapshot_score,
        snapshot_verdict=link.snapshot_verdict,
        snapshot_explanation=link.snapshot_explanation,
        added_by=link.added_by,
        added_at=link.created_at,
    )


def _get_ioc_or_none(db: DbSession, ioc_id: int) -> IOC | None:
    return db.get(IOC, ioc_id)


def _existing_case_ioc_ids(db: DbSession, case_id: int, ioc_ids: set[int]) -> set[int]:
    if not ioc_ids:
        return set()
    rows = db.scalars(
        select(CaseIOC.ioc_id).where(CaseIOC.case_id == case_id, CaseIOC.ioc_id.in_(ioc_ids))
    )
    return set(rows)


@router.post("", response_model=CaseOut, status_code=status.HTTP_201_CREATED)
def create_case(
    organization_id: int, payload: CaseCreate, membership: OrgMember, db: DbSession
) -> Case:
    case = Case(
        organization_id=organization_id,
        created_by=membership.user_id,
        title=payload.title,
        description=payload.description,
        status=payload.status,
        tags=payload.tags,
    )
    db.add(case)
    db.commit()
    db.refresh(case)
    return case


@router.get("", response_model=list[CaseOut])
def list_cases(organization_id: int, membership: OrgMember, db: DbSession) -> list[Case]:
    return list(
        db.scalars(
            select(Case)
            .where(Case.organization_id == organization_id)
            .order_by(Case.id.desc())
        )
    )


@router.get("/{case_id}", response_model=CaseOut)
def get_case(
    organization_id: int, case_id: int, membership: OrgMember, db: DbSession
) -> Case:
    return _get_case_or_404(db, organization_id, case_id)


@router.patch("/{case_id}", response_model=CaseOut)
def update_case(
    organization_id: int,
    case_id: int,
    payload: CaseUpdate,
    membership: OrgMember,
    db: DbSession,
) -> Case:
    case = _get_case_or_404(db, organization_id, case_id)
    for field, value in payload.model_dump(exclude_unset=True).items():
        setattr(case, field, value)
    db.commit()
    db.refresh(case)
    return case


@router.delete("/{case_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_case(
    organization_id: int, case_id: int, membership: OrgMember, db: DbSession
) -> None:
    case = _get_case_or_404(db, organization_id, case_id)
    db.delete(case)
    db.commit()


@router.post("/{case_id}/iocs", response_model=CaseIOCAddResponse, status_code=status.HTTP_201_CREATED)
def add_case_iocs(
    organization_id: int,
    case_id: int,
    payload: CaseIOCAddRequest,
    membership: OrgMember,
    db: DbSession,
) -> CaseIOCAddResponse:
    case = _get_case_or_404(db, organization_id, case_id)

    seen_in_request: set[int] = set()
    skipped: list[CaseIOCSkipped] = []
    to_add: list[CaseIOC] = []

    requested_ids = {item.ioc_id for item in payload.iocs}
    already_linked = _existing_case_ioc_ids(db, case.id, requested_ids)

    for item in payload.iocs:
        if item.ioc_id in seen_in_request:
            skipped.append(CaseIOCSkipped(ioc_id=item.ioc_id, reason="already_linked"))
            continue
        seen_in_request.add(item.ioc_id)

        if item.ioc_id in already_linked:
            skipped.append(CaseIOCSkipped(ioc_id=item.ioc_id, reason="already_linked"))
            continue

        ioc = _get_ioc_or_none(db, item.ioc_id)
        if ioc is None:
            skipped.append(CaseIOCSkipped(ioc_id=item.ioc_id, reason="not_found"))
            continue
        if ioc.organization_id != organization_id:
            skipped.append(CaseIOCSkipped(ioc_id=item.ioc_id, reason="wrong_organization"))
            continue

        to_add.append(
            CaseIOC(
                case_id=case.id,
                ioc_id=item.ioc_id,
                snapshot_score=item.snapshot_score,
                snapshot_verdict=item.snapshot_verdict,
                snapshot_explanation=item.snapshot_explanation,
                added_by=membership.user_id,
            )
        )

    if not to_add:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            detail={"message": "No IOCs could be linked", "skipped": [s.model_dump() for s in skipped]},
        )

    db.add_all(to_add)
    db.commit()

    link_ids = [link.id for link in to_add]
    links = db.scalars(
        select(CaseIOC)
        .options(joinedload(CaseIOC.ioc))
        .where(CaseIOC.id.in_(link_ids))
        .order_by(CaseIOC.id)
    )
    return CaseIOCAddResponse(added=[_case_ioc_out(link) for link in links], skipped=skipped)


@router.get("/{case_id}/iocs", response_model=list[CaseIOCOut])
def list_case_iocs(
    organization_id: int, case_id: int, membership: OrgMember, db: DbSession
) -> list[CaseIOCOut]:
    case = _get_case_or_404(db, organization_id, case_id)
    links = db.scalars(
        select(CaseIOC)
        .options(joinedload(CaseIOC.ioc))
        .where(CaseIOC.case_id == case.id)
        .order_by(CaseIOC.id.desc())
    )
    return [_case_ioc_out(link) for link in links]


@router.delete("/{case_id}/iocs/{ioc_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove_case_ioc(
    organization_id: int,
    case_id: int,
    ioc_id: int,
    membership: OrgMember,
    db: DbSession,
) -> None:
    case = _get_case_or_404(db, organization_id, case_id)
    link = db.scalar(
        select(CaseIOC).where(CaseIOC.case_id == case.id, CaseIOC.ioc_id == ioc_id)
    )
    if link is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "IOC link not found")
    db.delete(link)
    db.commit()


@router.post("/{case_id}/notes", response_model=CaseNoteOut, status_code=status.HTTP_201_CREATED)
def create_case_note(
    organization_id: int,
    case_id: int,
    payload: CaseNoteCreate,
    membership: OrgMember,
    db: DbSession,
) -> Note:
    case = _get_case_or_404(db, organization_id, case_id)
    if payload.case_ioc_id is not None:
        case_ioc = db.scalar(
            select(CaseIOC).where(
                CaseIOC.id == payload.case_ioc_id,
                CaseIOC.case_id == case.id,
            )
        )
        if case_ioc is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Case IOC link not found")

    note = Note(
        case_id=case.id,
        case_ioc_id=payload.case_ioc_id,
        author_id=membership.user_id,
        content=payload.content,
    )
    db.add(note)
    db.commit()
    db.refresh(note)
    return note


@router.get("/{case_id}/notes", response_model=list[CaseNoteOut])
def list_case_notes(
    organization_id: int, case_id: int, membership: OrgMember, db: DbSession
) -> list[Note]:
    case = _get_case_or_404(db, organization_id, case_id)
    return list(
        db.scalars(
            select(Note).where(Note.case_id == case.id).order_by(Note.id.desc())
        )
    )


@router.delete("/{case_id}/notes/{note_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_case_note(
    organization_id: int,
    case_id: int,
    note_id: int,
    membership: OrgMember,
    db: DbSession,
) -> None:
    case = _get_case_or_404(db, organization_id, case_id)
    note = db.scalar(select(Note).where(Note.id == note_id, Note.case_id == case.id))
    if note is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Note not found")
    db.delete(note)
    db.commit()


ExportFormat = Literal["json", "csv", "html"]
_EXPORT_CSV_FIELDS = (
    "row_type",
    "case_id",
    "case_title",
    "case_status",
    "case_description",
    "case_tags",
    "case_created_by",
    "case_created_at",
    "case_updated_at",
    "ioc_link_id",
    "ioc_id",
    "ioc_type",
    "ioc_value",
    "snapshot_score",
    "snapshot_verdict",
    "snapshot_explanation",
    "ioc_added_by",
    "ioc_added_at",
    "note_id",
    "note_content",
    "note_author_id",
    "note_created_at",
    "note_case_ioc_id",
)


def _case_export_data(db: DbSession, case: Case) -> dict:
    links = list(
        db.scalars(
            select(CaseIOC)
            .options(joinedload(CaseIOC.ioc))
            .where(CaseIOC.case_id == case.id)
            .order_by(CaseIOC.id)
        )
    )
    notes = list(
        db.scalars(select(Note).where(Note.case_id == case.id).order_by(Note.id))
    )
    case_out = CaseOut.model_validate(case).model_dump(mode="json")
    iocs = [
        CaseIOCOut.model_validate(_case_ioc_out(link)).model_dump(mode="json")
        for link in links
    ]
    note_out = [CaseNoteOut.model_validate(note).model_dump(mode="json") for note in notes]
    return {"case": case_out, "iocs": iocs, "notes": note_out}


def _csv_export(data: dict) -> str:
    output = io.StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=_EXPORT_CSV_FIELDS, lineterminator="\n")
    writer.writeheader()
    case = data["case"]
    case_fields = {
        "case_id": case["id"],
        "case_title": case["title"],
        "case_status": case["status"],
        "case_description": case["description"] or "",
        "case_tags": ", ".join(case["tags"]),
        "case_created_by": case["created_by"],
        "case_created_at": case["created_at"],
        "case_updated_at": case["updated_at"],
    }

    wrote_row = False
    for ioc in data["iocs"]:
        writer.writerow(
            {
                **case_fields,
                "row_type": "ioc",
                "ioc_link_id": ioc["id"],
                "ioc_id": ioc["ioc_id"],
                "ioc_type": ioc["ioc_type"],
                "ioc_value": ioc["ioc_value"],
                "snapshot_score": ioc["snapshot_score"],
                "snapshot_verdict": ioc["snapshot_verdict"],
                "snapshot_explanation": ioc["snapshot_explanation"] or "",
                "ioc_added_by": ioc["added_by"],
                "ioc_added_at": ioc["added_at"],
            }
        )
        wrote_row = True
    for note in data["notes"]:
        writer.writerow(
            {
                **case_fields,
                "row_type": "note",
                "note_id": note["id"],
                "note_content": note["content"],
                "note_author_id": note["author_id"],
                "note_created_at": note["created_at"],
                "note_case_ioc_id": note["case_ioc_id"],
            }
        )
        wrote_row = True
    if not wrote_row:
        writer.writerow({**case_fields, "row_type": "case"})
    return output.getvalue()


def _html_export(data: dict) -> str:
    case = data["case"]

    def esc(value: object) -> str:
        return html_lib.escape("" if value is None else str(value))

    ioc_rows = "".join(
        "<tr>"
        f"<td>{esc(ioc['ioc_value'])}</td>"
        f"<td>{esc(ioc['ioc_type'])}</td>"
        f"<td>{esc(ioc['snapshot_score'])}</td>"
        f"<td>{esc(ioc['snapshot_verdict'])}</td>"
        f"<td>{esc(ioc['snapshot_explanation'])}</td>"
        f"<td>{esc(ioc['added_by'])}</td>"
        f"<td>{esc(ioc['added_at'])}</td>"
        "</tr>"
        for ioc in data["iocs"]
    )
    note_items = "".join(
        "<li>"
        f"<p>{esc(note['content'])}</p>"
        f"<small>{esc(note['created_at'])} · author {esc(note['author_id'])}"
        f" · case IOC {esc(note['case_ioc_id'])}</small>"
        "</li>"
        for note in data["notes"]
    )
    tags = ", ".join(case["tags"])
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Case {esc(case["id"])}: {esc(case["title"])}</title>
<style>
body {{ font: 15px/1.5 system-ui, sans-serif; max-width: 1100px; margin: 2rem auto; padding: 0 1rem; color: #202124; }}
h1 {{ margin-bottom: .25rem; }} h2 {{ margin-top: 2rem; border-bottom: 1px solid #ddd; padding-bottom: .35rem; }}
dl {{ display: grid; grid-template-columns: 10rem 1fr; gap: .35rem 1rem; }} dt {{ font-weight: 600; }}
table {{ width: 100%; border-collapse: collapse; }} th, td {{ border: 1px solid #ddd; padding: .45rem; text-align: left; vertical-align: top; }}
th {{ background: #f3f4f6; }} td {{ white-space: pre-wrap; }} li {{ margin: .8rem 0; }}
</style>
</head>
<body>
<h1>{esc(case["title"])}</h1>
<dl>
<dt>Status</dt><dd>{esc(case["status"])}</dd>
<dt>Case ID</dt><dd>{esc(case["id"])}</dd>
<dt>Organization ID</dt><dd>{esc(case["organization_id"])}</dd>
<dt>Created by</dt><dd>{esc(case["created_by"])}</dd>
<dt>Tags</dt><dd>{esc(tags)}</dd>
<dt>Created</dt><dd>{esc(case["created_at"])}</dd>
<dt>Updated</dt><dd>{esc(case["updated_at"])}</dd>
<dt>Description</dt><dd>{esc(case["description"])}</dd>
</dl>
<h2>Linked IOCs</h2>
<table><thead><tr><th>Value</th><th>Type</th><th>Score</th><th>Verdict</th><th>Snapshot explanation</th><th>Added by</th><th>Added at</th></tr></thead>
<tbody>{ioc_rows or '<tr><td colspan="7">No linked IOCs.</td></tr>'}</tbody></table>
<h2>Notes</h2>
<ol>{note_items or '<li>No notes.</li>'}</ol>
</body>
</html>
"""


@router.get("/{case_id}/export")
def export_case(
    organization_id: int,
    case_id: int,
    membership: OrgMember,
    db: DbSession,
    format: ExportFormat = "json",
) -> Response:
    case = _get_case_or_404(db, organization_id, case_id)
    data = _case_export_data(db, case)
    filename = f"case-{case.id}.{format}"
    headers = {"Content-Disposition": f'attachment; filename="{filename}"'}

    if format == "json":
        return Response(
            content=json.dumps(data, ensure_ascii=False, sort_keys=True, indent=2),
            media_type="application/json",
            headers=headers,
        )
    if format == "csv":
        return Response(content=_csv_export(data), media_type="text/csv", headers=headers)
    return Response(content=_html_export(data), media_type="text/html", headers=headers)
