import TransactionView from "@/components/TransactionView";

export default async function TransactionPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;
  return <TransactionView id={decodeURIComponent(id)} />;
}
