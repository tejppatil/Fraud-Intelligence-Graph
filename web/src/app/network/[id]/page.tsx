import NetworkView from "@/components/NetworkView";

export default async function NetworkPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;
  return <NetworkView id={decodeURIComponent(id)} />;
}
