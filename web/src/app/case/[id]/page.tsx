import CaseView from "@/components/CaseView";

export default async function CasePage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;
  return <CaseView id={decodeURIComponent(id)} />;
}
