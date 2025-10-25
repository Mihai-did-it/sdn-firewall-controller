from pox.core import core
import pox.openflow.libopenflow_01 as of


log = core.getLogger()


class Firewall(object):
   def __init__(self, connection):
       self.connection = connection
       connection.addListeners(self)


   def _handle_PacketIn(self, event):
       packet = event.parsed
       if not packet.parsed:
           log.warning("Ignored incomplete packet!")
           return


       packet_in = event.ofp
       self.do_firewall(packet, packet_in)


   def accept(self, packet_in):
       msg = of.ofp_packet_out()
       msg.data = packet_in
       msg.in_port = packet_in.in_port
       msg.actions.append(of.ofp_action_output(port=of.OFPP_NORMAL))
       self.connection.send(msg)
       log.info("Packet Accepted - Set up flow in switch")


   def drop(self, packet, packet_in):
       log.info("Dropping Packet...flow block set")
       msg = of.ofp_flow_mod()
       msg.match = of.ofp_match.from_packet(packet, packet_in.in_port)
       self.connection.send(msg)


   def do_firewall(self, packet, packet_in):
       if packet.find("arp"):
           log.info("Handling ARP pkts - Rule 1 Acceptd")
           self.accept(packet_in)
       elif packet.find("icmp"):
           ip_header = packet.find('ipv4')
           if ip_header and ip_header.dstip == "10.1.1.1":
               log.info("ICMP flood risk to srv - Dropped!")
               self.drop(packet, packet_in)
           else:
               log.info("ICMP traffic ok - passing by rule 2")
               self.accept(packet_in)
       elif packet.find("tcp"):
           log.info("TCP pkt detected")
           self.handle_tcp(packet, packet_in)
       elif packet.find("udp"):
           log.info("Handling UDP")
           self.handle_udp(packet, packet_in)
       else:
           log.info("Unrecog packet - dropping")
           self.drop(packet, packet_in)


   def handle_tcp(self, packet, packet_in):
       ip_header = packet.find('ipv4')
       if ip_header:
           src = ip_header.srcip
           dst = ip_header.dstip


           if (src == "10.1.1.2" and dst == "10.1.1.1"):
               log.info("Laptop -> Server TCP pass - Rule 3")
               self.accept(packet_in)
           elif (src == "10.1.1.1" and dst == "10.1.1.2"):
               log.info("Server -> Laptop TCP accepted by 4th rule")
               self.accept(packet_in)
           elif (src == "10.1.1.2" and dst == "10.1.2.1"):
               log.info("Laptop to Lights TCP - Rule 5 ok")
               self.accept(packet_in)
           elif (src == "10.1.2.1" and dst == "10.1.1.2"):
               log.info("TCP Laptop frm lights Rule6 pass")
               self.accept(packet_in)
           else:
               log.info(f"TCP src {src} to dst {dst} default drop rule")
               self.drop(packet, packet_in)


   def handle_udp(self, packet, packet_in):
       ip_header = packet.find('ipv4')
       if ip_header:
           src = ip_header.srcip
           dst = ip_header.dstip


           if (src == "10.1.1.2" and dst == "10.1.2.2"):
               log.info("UDP from Laptop to Fridge - Rule 7 pass")
               self.accept(packet_in)
           elif (src == "10.1.1.2" and dst == "10.1.1.1"):
               log.info("UDP traffic Laptop to Server - by Rule 8")
               self.accept(packet_in)
           elif (src == "10.1.1.1" and dst == "10.1.1.2"):
               log.info("UDP from Server to Laptop rule 9")
               self.accept(packet_in)
           else:
               log.info(f"UDP src: {src} to dst: {dst} Dropped")
               self.drop(packet, packet_in)


def launch():
   def start_switch(event):
       log.debug("Switch Control initiated for %s" % (event.connection,))
       Firewall(event.connection)
   core.openflow.addListenerByName("ConnectionUp", start_switch)



