from collections import defaultdict, deque
from statistics import median
import time

from pox.core import core
from pox.lib.packet.ethernet import ethernet
from pox.lib.packet.ipv4 import ipv4
from pox.lib.recoco import Timer
import pox.openflow.libopenflow_01 as of


log = core.getLogger()


class ProjectController(object):


  def __init__(self, training_by_destination, burst_window,
               flow_idle_timeout, link_capacity_mbps):
    self.training_by_destination = training_by_destination
    self.training_keys = set(training_by_destination.values())
    self.burst_window = float(burst_window)
    self.flow_idle_timeout = int(flow_idle_timeout)
    self.link_capacity_bps = float(link_capacity_mbps) * 1000 * 1000
    self.controller_start = time.time()

    self.connections = {}
    self.neighbor_ports = defaultdict(dict)
    self.mac_locations = {}


    self.link_load = defaultdict(float)
    self.flow_records = {}
    self.next_cookie = 1
    self.seen_syns = {}
    self.trainings = {key: self._new_training_state(key)
                      for key in self.training_keys}

    core.openflow.addListeners(self)
    core.openflow_discovery.addListeners(self)
    log.info("Project controller started: trainings=%s burst_window=%.3fs "
             "capacity=%.1fMbps", self._training_summary(),
             self.burst_window, self.link_capacity_bps / 1000000.0)


  def _new_training_state(self, key):
    return {
      'key': key,
      'active_round': None,


      'round_starts': deque(maxlen=12),
      'k_samples': deque(maxlen=12),
      'period_samples': deque(maxlen=11),
      'd_samples': deque(maxlen=64),
      'path_cursor': 0,
    }


  def _training_summary(self):
    return ','.join('%s@%s' % key for key in sorted(self.training_keys))


  def _handle_ConnectionUp(self, event):
    self.connections[event.dpid] = event.connection
    log.info("SWITCH_UP dpid=%s", event.dpid)


  def _handle_ConnectionDown(self, event):
    self.connections.pop(event.dpid, None)
    self.neighbor_ports.pop(event.dpid, None)
    for neighbors in self.neighbor_ports.values():
      neighbors.pop(event.dpid, None)
    log.info("SWITCH_DOWN dpid=%s", event.dpid)


  def _handle_LinkEvent(self, event):
    link = event.link
    if event.added:
      self.neighbor_ports[link.dpid1][link.dpid2] = link.port1
      self.neighbor_ports[link.dpid2][link.dpid1] = link.port2
      log.info("LINK_UP %s.%s <-> %s.%s", link.dpid1, link.port1,
               link.dpid2, link.port2)
    else:
      self.neighbor_ports[link.dpid1].pop(link.dpid2, None)
      self.neighbor_ports[link.dpid2].pop(link.dpid1, None)
      log.info("LINK_DOWN %s.%s <-> %s.%s", link.dpid1, link.port1,
               link.dpid2, link.port2)


  def _is_switch_facing_port(self, dpid, port):
    return port in self.neighbor_ports.get(dpid, {}).values()


  def _learn_source_mac(self, packet, dpid, in_port):
    if packet.src.is_multicast or self._is_switch_facing_port(dpid, in_port):
      return
    location = (dpid, in_port)
    if self.mac_locations.get(packet.src) != location:
      self.mac_locations[packet.src] = location
      log.info("HOST_LEARNED mac=%s dpid=%s port=%s", packet.src, dpid,
               in_port)


  def _handle_PacketIn(self, event):
    packet = event.parsed
    if packet is None or not packet.parsed or packet.type == ethernet.LLDP_TYPE:
      return

    self._learn_source_mac(packet, event.dpid, event.port)


    if packet.dst.is_multicast or packet.dst not in self.mac_locations:
      self._flood(event)
      return

    destination_dpid, destination_port = self.mac_locations[packet.dst]
    paths = self._all_shortest_paths(event.dpid, destination_dpid)
    if not paths:
      log.warning("NO_PATH source_dpid=%s destination_dpid=%s", event.dpid,
                  destination_dpid)
      self._flood(event)
      return

    ip_packet = packet.find('ipv4')
    tcp_packet = packet.find('tcp')
    training_key = self._training_key(ip_packet, tcp_packet)
    if training_key is not None and tcp_packet.SYN and not tcp_packet.ACK:
      self._handle_training_syn(event, packet, ip_packet, tcp_packet,
                                training_key, paths, destination_port)
      return


    self._install_unidirectional(event, packet, paths[0], destination_port)


  def _flood(self, event):
    message = of.ofp_packet_out()
    message.data = event.ofp
    message.in_port = event.port
    message.actions.append(of.ofp_action_output(port=of.OFPP_FLOOD))
    event.connection.send(message)


  def _training_key(self, ip_packet, tcp_packet):
    if ip_packet is None or tcp_packet is None:
      return None


    return self.training_by_destination.get(
        (str(ip_packet.dstip), int(tcp_packet.dstport)))


  def _handle_training_syn(self, event, packet, ip_packet, tcp_packet,
                           training_key, paths, destination_port):
    now = time.time()
    flow_key = (str(ip_packet.srcip), int(tcp_packet.srcport),
                str(ip_packet.dstip), int(tcp_packet.dstport))
    if self._is_retransmission(flow_key, now):
      return

    state = self.trainings[training_key]


    current_round = self._record_training_syn(state, str(ip_packet.srcip),
                                              flow_key, now)


    rate_estimate = self._estimated_flow_rate(state)
    path = self._choose_least_loaded_path(state, paths, rate_estimate)
    cookie = self._allocate_cookie()

    if not self._install_bidirectional_tcp_path(event, packet, path,
                                                destination_port, cookie):
      self._flood(event)
      return

    path_links = list(zip(path, path[1:]))
    for link in path_links:
      self.link_load[link] += rate_estimate

    current_round['cookies'].add(cookie)
    self.flow_records[cookie] = {
      'training_key': training_key,
      'round': current_round,
      'worker': str(ip_packet.srcip),
      'path_links': path_links,
      'rate_estimate': rate_estimate,
    }
    log.info("FLOW_ASSIGNED training=%s worker=%s destination=%s:%s "
             "path=%s cookie=%s estimated_rate=%.0fbps candidates=%s",
             training_key[0], ip_packet.srcip, ip_packet.dstip,
             tcp_packet.dstport, '->'.join(str(dpid) for dpid in path),
             cookie, rate_estimate, len(paths))


  def _install_unidirectional(self, event, packet, path, destination_port):
    return self._install_path(
        event, packet, path, event.port, destination_port,
        lambda in_port: of.ofp_match.from_packet(packet, in_port), 0, False)


  def _install_bidirectional_tcp_path(self, event, packet, path,
                                      destination_port, cookie):
    forward = self._install_path(
        event, packet, path, event.port, destination_port,
        lambda in_port: of.ofp_match.from_packet(packet, in_port), cookie,
        True)
    if not forward:
      return False
    return self._install_path(
        None, packet, list(reversed(path)), destination_port, event.port,
        lambda in_port: self._reverse_tcp_match(packet, in_port), 0, False)


  def _install_path(self, event, packet, path, source_port, destination_port,
                    match_builder, cookie, report_removal):
    if not path:
      return False
    for index, dpid in enumerate(path):
      connection = self.connections.get(dpid)
      if connection is None:
        return False
      in_port = (source_port if index == 0 else
                 self.neighbor_ports.get(dpid, {}).get(path[index - 1]))
      out_port = (destination_port if index == len(path) - 1 else
                  self.neighbor_ports.get(dpid, {}).get(path[index + 1]))
      if in_port is None or out_port is None:
        return False

      message = of.ofp_flow_mod()
      message.match = match_builder(in_port)
      message.priority = 100
      message.idle_timeout = self.flow_idle_timeout
      message.hard_timeout = 180
      message.cookie = cookie
      if report_removal and index == 0:
        message.flags |= of.OFPFF_SEND_FLOW_REM
      if event is not None and index == 0 and event.ofp.buffer_id is not None:
        message.buffer_id = event.ofp.buffer_id
      message.actions.append(of.ofp_action_output(port=out_port))
      connection.send(message)

    if event is not None and event.ofp.buffer_id is None:
      first_out_port = (destination_port if len(path) == 1 else
                        self.neighbor_ports[path[0]][path[1]])
      message = of.ofp_packet_out()
      message.data = event.ofp
      message.in_port = source_port
      message.actions.append(of.ofp_action_output(port=first_out_port))
      self.connections[path[0]].send(message)
    return True


  def _reverse_tcp_match(self, packet, in_port):
    ip_packet = packet.find('ipv4')
    tcp_packet = packet.find('tcp')
    match = of.ofp_match()
    match.in_port = in_port
    match.dl_type = ethernet.IP_TYPE
    match.dl_src = packet.dst
    match.dl_dst = packet.src
    match.nw_proto = ipv4.TCP_PROTOCOL
    match.nw_src = ip_packet.dstip
    match.nw_dst = ip_packet.srcip
    match.tp_src = tcp_packet.dstport
    match.tp_dst = tcp_packet.srcport
    return match


  def _all_shortest_paths(self, source, destination):
    if source == destination:
      return [[source]]
    frontier = deque([[source]])
    shortest_length = None
    paths = []
    best_depth = {source: 0}
    while frontier:
      path = frontier.popleft()
      current = path[-1]
      if shortest_length is not None and len(path) > shortest_length:
        continue
      for neighbor in sorted(self.neighbor_ports.get(current, {})):
        if neighbor in path:
          continue
        candidate = path + [neighbor]
        if neighbor == destination:
          shortest_length = len(candidate)
          paths.append(candidate)
          continue
        depth = len(candidate) - 1
        if shortest_length is None and depth <= best_depth.get(neighbor, depth):
          best_depth[neighbor] = depth
          frontier.append(candidate)
    return paths


  def _estimated_flow_rate(self, state):
    if state['d_samples'] and state['period_samples']:


      return median(state['d_samples']) * 8.0 / median(state['period_samples'])
    return self.link_capacity_bps / 4.0


  def _choose_least_loaded_path(self, state, paths, rate_estimate):


    def score(path):
      utilization = [(self.link_load[(left, right)] + rate_estimate)
                     / self.link_capacity_bps
                     for left, right in zip(path, path[1:])]
      return (max(utilization) if utilization else 0, sum(utilization))

    best_score = min(score(path) for path in paths)
    equally_good = [path for path in paths if score(path) == best_score]
    selected = equally_good[state['path_cursor'] % len(equally_good)]
    state['path_cursor'] += 1
    return selected


  def _is_retransmission(self, flow_key, now):
    previous = self.seen_syns.get(flow_key)
    self.seen_syns[flow_key] = now
    for key in [key for key, timestamp in self.seen_syns.items()
                if now - timestamp > 15.0]:
      del self.seen_syns[key]
    return previous is not None and now - previous < 15.0


  def _record_training_syn(self, state, worker, flow_key, now):
    current = state['active_round']
    if current is None or now - current['start'] > self.burst_window:
      if current is not None:
        self._close_round(state, current)
      current = {
        'start': now,
        'workers': set(),
        'flows': set(),
        'cookies': set(),
      }
      state['active_round'] = current
      Timer(self.burst_window, lambda: self._close_round(state, current))
      log.info("ROUND_START training=%s t=%.3f", state['key'][0],
               now - self.controller_start)
    if worker not in current['workers']:
      log.info("WORKER_DISCOVERED training=%s worker=%s", state['key'][0],
               worker)


    current['workers'].add(worker)
    current['flows'].add(flow_key)
    return current


  def _close_round(self, state, current):
    if state['active_round'] is not current:
      return
    state['active_round'] = None
    start = current['start']


    if state['round_starts']:
      state['period_samples'].append(start - state['round_starts'][-1])
    state['round_starts'].append(start)


    state['k_samples'].append(len(current['workers']))


    estimated_k = int(round(median(state['k_samples'])))
    estimated_d = median(state['d_samples']) if state['d_samples'] else None
    estimated_t = median(state['period_samples']) if state['period_samples'] else None
    estimated_phi = (None if estimated_t is None else
                     (start - self.controller_start) % estimated_t)
    log.info("ROUND_COMPLETE training=%s K=%s workers=[%s] D_wire=%s "
             "T=%s phi=%s", state['key'][0], estimated_k,
             ','.join(sorted(current['workers'])),
             'pending' if estimated_d is None else int(estimated_d),
             'pending' if estimated_t is None else '%.3fs' % estimated_t,
             'pending' if estimated_phi is None else '%.3fs' % estimated_phi)


  def _handle_FlowRemoved(self, event):
    record = self.flow_records.pop(event.ofp.cookie, None)
    if record is None:
      return
    for link in record['path_links']:
      self.link_load[link] = max(0, self.link_load[link]
                                 - record['rate_estimate'])
    wire_bytes = int(event.ofp.byte_count)
    state = self.trainings[record['training_key']]
    if wire_bytes > 0:


      state['d_samples'].append(wire_bytes)
    estimate = median(state['d_samples']) if state['d_samples'] else 0
    log.info("FLOW_COMPLETE training=%s worker=%s wire_bytes=%s "
             "D_wire_estimate=%s duration=%ss", record['training_key'][0],
             record['worker'], wire_bytes, int(estimate),
             event.ofp.duration_sec)


  def _allocate_cookie(self):
    cookie = self.next_cookie
    self.next_cookie += 1
    return cookie


def _parse_training_port_groups(value):
  result = {}
  for spec in str(value).split(','):
    name, destination = spec.strip().split('@', 1)
    ip_address, ports = destination.rsplit(':', 1)
    first, last = [int(part) for part in ports.split('-', 1)]
    key = (name, ip_address)
    for port in range(first, last + 1):
      result[(ip_address, port)] = key
  if not result:
    raise RuntimeError('At least one training port group is required')
  return result


def launch(training_port_groups, burst_window=0.75, flow_idle_timeout=3,
           link_capacity_mbps=100):
  core.registerNew(ProjectController,
                   _parse_training_port_groups(training_port_groups),
                   burst_window, flow_idle_timeout, link_capacity_mbps)
