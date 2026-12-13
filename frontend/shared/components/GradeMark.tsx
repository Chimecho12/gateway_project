// 등급 표지(C·S·O). 색만으로 구분하지 않도록 글자와 접근성 이름을 함께 둔다.

const LABEL = { C: "기밀", S: "민감", O: "공개" } as const;
type Grade = keyof typeof LABEL;

function isGrade(v: unknown): v is Grade {
  return v === "C" || v === "S" || v === "O";
}

export function GradeMark({ grade, title }: { grade: string | null | undefined; title?: string }) {
  if (!isGrade(grade)) {
    return (
      <span className="grade grade-none" role="img" aria-label="등급 없음" title={title ?? "등급 없음"}>
        -
      </span>
    );
  }
  const name = `${grade} 등급(${LABEL[grade]})`;
  return (
    <span className={`grade grade-${grade.toLowerCase()}`} role="img" aria-label={name} title={title ? `${name} ${title}` : name}>
      {grade}
    </span>
  );
}
