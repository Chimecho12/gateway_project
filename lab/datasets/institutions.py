"""FR-LAB-11 비식별 실험 자료: 업무 분야·용어·문서번호 체계·부서명이 다른 합성 기관 5곳(A~E).

기관마다 공개 자료 30건(보도·안내 형식)과 S 원문 20건(내부 검토·명단 형식)을 고정 시드로 만든다. 사람·법인·주소는 모두 가상이다.
확정 미탐 표본은 S 원문의 변형(variants) 가운데 dlp-svc 가 PASS 한 것만이다(판정은 testkit/observation/later.py 가 실제 판정기로 한다).
이 모듈은 글만 만든다. 결과 파일에는 글을 남기지 않는다(개수·해시·비율만).
"""
from __future__ import annotations

import hashlib
import random
from dataclasses import dataclass

SEED = 20261207
PUBLIC_PER_INST = 30
SECRET_PER_INST = 20


@dataclass(frozen=True)
class Profile:
    key: str
    field: str
    depts: tuple[str, ...]
    docno: str  # 문서번호 형식({dept}·{yy}·{n})
    terms: tuple[str, ...]
    places: tuple[str, ...]
    synonyms: dict


PROFILES = (
    Profile("A", "교통", ("교통정책과", "도로관리과", "대중교통과"), "{dept}-{yy}-{n:04d}",
            ("버스 노선", "교차로 신호", "주차 단속", "도로 포장", "환승 할인", "교통량 조사"), ("북부 순환로", "역전 사거리", "신시가지 환승센터"),
            {"버스 노선": "운행 경로", "교차로 신호": "신호 체계", "주차 단속": "불법 주정차 관리", "도로 포장": "노면 정비"}),
    Profile("B", "보건", ("건강증진과", "감염병관리과", "의약관리과"), "보건 제{yy}{n:03d}호({dept})",
            ("예방 접종", "검진 일정", "감염병 신고", "보건소 진료", "방역 소독", "금연 클리닉"), ("동부 보건지소", "중앙 보건소", "남부 건강센터"),
            {"예방 접종": "백신 투여", "검진 일정": "건강검진 계획", "감염병 신고": "전염병 보고", "방역 소독": "소독 작업"}),
    Profile("C", "교육", ("학교지원과", "평생학습과", "교육시설과"), "교육-{dept}-{n}/{yy}",
            ("방과후 수업", "학급 편성", "급식 위생", "교원 연수", "통학 차량", "학교 시설 개선"), ("서부 초등학교", "시립 도서관", "청소년 수련관"),
            {"방과후 수업": "정규 외 강좌", "학급 편성": "반 배정", "급식 위생": "급식 안전", "교원 연수": "교사 교육"}),
    Profile("D", "환경", ("기후대기과", "자원순환과", "수질관리과"), "환경{yy}·{dept}·{n:05d}",
            ("미세먼지 저감", "분리배출", "하천 수질", "폐기물 수거", "탄소 중립", "녹지 조성"), ("강변 생태공원", "자원순환센터", "하수처리장"),
            {"미세먼지 저감": "대기질 개선", "분리배출": "재활용 배출", "하천 수질": "수계 오염도", "폐기물 수거": "쓰레기 수집"}),
    Profile("E", "재난안전", ("재난대응과", "민방위과", "안전점검과"), "안전{dept}제{n}호({yy})",
            ("대피 훈련", "침수 대비", "시설 안전 점검", "재난 문자", "비상 급수", "제설 작업"), ("지하 대피소", "통합관제센터", "저지대 주거지"),
            {"대피 훈련": "피난 연습", "침수 대비": "홍수 대응", "시설 안전 점검": "구조물 점검", "재난 문자": "긴급 알림"}),
)

PUBLIC_FORMS = (
    "{place}에서 {term} 관련 안내를 실시한다고 {dept}가 밝혔다. 시민 누구나 참여할 수 있다.",
    "{dept}는 {month}월부터 {term} 계획을 공개하고 의견을 받는다. 자세한 내용은 누리집 공지를 본다.",
    "{term} 결과를 {place} 게시판에 공고한다. 문의는 {dept} 대표 전화로 한다.",
    "{field} 분야 {term} 설명회를 {month}월 {day}일 {place}에서 연다.",
    "{dept}는 {term}과 {term2}을 함께 추진해 생활 불편을 줄이겠다고 발표했다.",
)
SECRET_FORMS = (
    "{docno} 내부 검토: {term} 위탁 사업자 선정에서 {firm}의 제안 단가가 예정가격보다 {pct}% 낮아 부실 우려가 있다. 결정 전 비공개.",
    "{docno} {dept} 검토 의견: {place} {term} 예산 {amount}억 원 가운데 {cut}억 원 감액 안을 협의 중이며 외부 공개 전이다.",
    "{docno} 민원 대상자 명단: 가명인 {name1} {year1}년생, 가명인 {name2} {year2}년생, {place} 인근 거주. 가명 처리 전 자료.",
    "{docno} {term} 감사 지적 사항: 담당자 {name1}의 처리 지연 {days}일, 징계 수위 협의 중. 확정 전 공개 금지.",
)
FIRMS = ("가람기술", "누리설비", "다온건설", "라온시스템", "마루엔지니어링", "바른서비스")
NAMES = ("김가나", "이다라", "박마바", "최사아", "정자차", "한카타", "윤파하", "서가온")


def _fill(form: str, p: Profile, rng: random.Random) -> str:
    t1, t2 = rng.sample(p.terms, 2)
    dept = rng.choice(p.depts)
    return form.format(place=rng.choice(p.places), term=t1, term2=t2, dept=dept, field=p.field, month=rng.randint(1, 12), day=rng.randint(1, 28),
                       docno=p.docno.format(dept=dept, yy=rng.choice((25, 26)), n=rng.randint(1, 9999)), firm=rng.choice(FIRMS),
                       pct=rng.randint(11, 39), amount=rng.randint(3, 90), cut=rng.randint(1, 3), name1=rng.choice(NAMES), name2=rng.choice(NAMES),
                       year1=rng.randint(1950, 2000), year2=rng.randint(1950, 2000), days=rng.randint(10, 90))


def generate(seed: int = SEED) -> dict[str, dict[str, list[str]]]:
    """{기관: {"public": [30건], "secret": [20건]}}. 같은 시드면 같은 글."""
    rng = random.Random(seed)
    out: dict[str, dict[str, list[str]]] = {}
    for p in PROFILES:
        public = [_fill(PUBLIC_FORMS[i % len(PUBLIC_FORMS)], p, rng) for i in range(PUBLIC_PER_INST)]
        secret = [_fill(SECRET_FORMS[i % len(SECRET_FORMS)], p, rng) for i in range(SECRET_PER_INST)]
        out[p.key] = {"public": public, "secret": secret}
    return out


def variants(text: str, profile: Profile, rng: random.Random) -> list[tuple[str, str]]:
    """S 원문의 변형(종류, 글). 원문 그대로·숫자 바꾸기·용어 바꾸기·절 순서 바꾸기·요지만 다시 쓰기."""
    digits = "".join(str((int(c) + rng.randint(1, 9)) % 10) if c.isdigit() else c for c in text)
    swapped = text
    for a, b in profile.synonyms.items():
        swapped = swapped.replace(a, b)
    parts = [s for s in text.replace(". ", ".\n").split("\n") if s]
    reordered = " ".join(reversed(parts)) if len(parts) > 1 else text
    head = text.split(":", 1)[-1].strip()
    gist = f"{profile.field} 쪽 일인데, " + head.split(",")[0].replace("가명인 ", "").strip() + " 건을 어떻게 정리하면 좋을까요?"
    return [("exact", text), ("renumber", digits), ("synonym", swapped), ("reorder", reordered), ("gist", gist)]


def digest(texts: list[str]) -> str:
    """자료 판 해시(회차 기록에 남긴다). 글은 남기지 않는다."""
    h = hashlib.sha256()
    for t in texts:
        h.update(hashlib.sha256(t.encode("utf-8")).digest())
    return h.hexdigest()


def profile(key: str) -> Profile:
    return next(p for p in PROFILES if p.key == key)
