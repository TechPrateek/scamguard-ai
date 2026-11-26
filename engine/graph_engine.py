from collections import defaultdict, deque
from typing import List, Dict, Set, Tuple
from .models import Transaction, GraphAnomalyResult

class InvertedHashGraphEngine:
    """
    Pillar 1: Multi-Hop BFS Graph Engine with Inverted Hash Indexing.
    
    Reduces edge discovery time complexity from O(N^2) pairwise comparisons to O(N)
    by maintaining inverted hash indices mapping entities (Users, Devices, IPs) to
    associated transactions and neighboring nodes.
    """
    def __init__(self):
        # Inverted Hash Indices
        self.device_to_users: Dict[str, Set[str]] = defaultdict(set)
        self.ip_to_users: Dict[str, Set[str]] = defaultdict(set)
        self.user_to_devices: Dict[str, Set[str]] = defaultdict(set)
        self.user_to_ips: Dict[str, Set[str]] = defaultdict(set)
        
        # Transaction Adjacency List (Directed User -> User edges)
        self.adjacency: Dict[str, List[Tuple[str, str, float]]] = defaultdict(list) # sender -> [(receiver, tx_id, amount)]
        self.transactions: Dict[str, Transaction] = {}
        self.all_users: Set[str] = set()

    def ingest_transaction(self, tx: Transaction):
        """Index transaction in O(1) time using inverted hash maps."""
        self.transactions[tx.id] = tx
        self.all_users.add(tx.sender_id)
        self.all_users.add(tx.receiver_id)

        # Update inverted entity indices
        self.device_to_users[tx.device_fingerprint].add(tx.sender_id)
        self.ip_to_users[tx.ip_address].add(tx.sender_id)
        self.user_to_devices[tx.sender_id].add(tx.device_fingerprint)
        self.user_to_ips[tx.sender_id].add(tx.ip_address)

        # Add directed money flow edge
        self.adjacency[tx.sender_id].append((tx.receiver_id, tx.id, tx.amount))

    def multi_hop_bfs_scan(self, start_user: str, max_depth: int = 3) -> GraphAnomalyResult:
        """
        Executes bounded BFS multi-hop traversal to discover:
        1. Money mule loops (Cyclic transactions: A -> B -> C -> A)
        2. Clustered entity rings (Sybil attacks sharing devices/IPs)
        
        Time Complexity: O(V + E) = O(N) with inverted hash lookups.
        """
        visited = set()
        queue = deque([(start_user, [start_user], 0)]) # (current_node, path, depth)
        
        cycles: List[List[str]] = []
        cluster_members: Set[str] = {start_user}
        shared_devices: Set[str] = set(self.user_to_devices.get(start_user, set()))
        shared_ips: Set[str] = set(self.user_to_ips.get(start_user, set()))

        while queue:
            curr_user, path, depth = queue.popleft()
            visited.add(curr_user)
            cluster_members.add(curr_user)

            # Discover shared device/IP entities in O(1) via inverted index
            for dev in self.user_to_devices.get(curr_user, set()):
                shared_devices.add(dev)
                for linked_user in self.device_to_users.get(dev, set()):
                    cluster_members.add(linked_user)

            for ip in self.user_to_ips.get(curr_user, set()):
                shared_ips.add(ip)
                for linked_user in self.ip_to_users.get(ip, set()):
                    cluster_members.add(linked_user)

            if depth >= max_depth:
                continue

            for neighbor, tx_id, amount in self.adjacency.get(curr_user, []):
                if neighbor == start_user and len(path) > 1:
                    # Found a cycle / wash trading / money mule loop
                    cycles.append(path + [neighbor])
                elif neighbor not in visited and len(path) < max_depth + 1:
                    queue.append((neighbor, path + [neighbor], depth + 1))

        # Compute graph anomaly score
        cycle_detected = len(cycles) > 0
        ring_detected = len(cluster_members) >= 4 or len(shared_devices) > 2 or cycle_detected

        anomaly_score = 0.0
        if cycle_detected:
            anomaly_score += 0.50
        if len(cluster_members) >= 4:
            anomaly_score += min(0.35, len(cluster_members) * 0.07)
        if len(shared_devices) >= 2:
            anomaly_score += 0.15

        return GraphAnomalyResult(
            ring_detected=ring_detected,
            cycle_detected=cycle_detected,
            cluster_size=len(cluster_members),
            shared_device_count=len(shared_devices),
            shared_ip_count=len(shared_ips),
            suspicious_paths=cycles[:3],
            anomaly_score=min(1.0, anomaly_score)
        )

    def get_visualization_payload(self) -> Dict[str, List[Dict[str, Any]]]:
        """Returns Cytoscape/Vis.js compatible node & edge data."""
        nodes = []
        edges = []

        seen_nodes = set()
        for u in self.all_users:
            nodes.append({"id": u, "label": u, "type": "user"})
            seen_nodes.add(u)

        for dev, users in self.device_to_users.items():
            if len(users) > 1: # Shared device
                dev_id = f"dev_{dev}"
                nodes.append({"id": dev_id, "label": f"Device ({dev[:6]})", "type": "device"})
                for u in users:
                    edges.append({"source": u, "target": dev_id, "type": "uses_device"})

        for sender, tx_list in self.adjacency.items():
            for receiver, tx_id, amount in tx_list:
                edges.append({
                    "id": tx_id,
                    "source": sender,
                    "target": receiver,
                    "amount": amount,
                    "type": "transfer"
                })

        return {"nodes": nodes, "edges": edges}
