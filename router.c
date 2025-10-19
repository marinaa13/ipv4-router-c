#include "protocols.h"
#include "queue.h"
#include "merge_sort.h"
#include "lib.h"
#include <arpa/inet.h>
#include <string.h>
#include <stdlib.h>

#define R_TABLE_MAX_ENTRIES 1000000
#define ARP_TABLE_MAX_ENTRIES 1000000
#define ETHERTYPE_IP 0x0800
#define ETHERTYPE_ARP 0x0806
#define ICMP_PROTOCOL 1
#define ICMP_ECHO_REQUEST 8
#define ICMP_TIME_EXCEEDED 11
#define TIME_EXCEEDED_CODE 0
#define ICMP_DEST_UNREACHABLE 3
#define DEST_UNREACHABLE_CODE 0
#define ARP_TABLE_FILE "arp_table.txt"
#define ARP_REQUEST 1
#define ARP_REPLY 2
#define BROADCAST_MAC_INIT {0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

// Get the MAC address from the ARP table.
u_int8_t *get_mac_from_arp_table(struct arp_table_entry *arp_table, int arp_table_size, u_int32_t ip)
{   
	for (int i = 0; i < arp_table_size; i++)
		if (arp_table[i].ip == ip)
			return arp_table[i].mac;

	return NULL;
}

// Search for the best route in the routing table using binary search.
struct route_table_entry *bin_search_route(struct route_table_entry *table, int table_size, u_int32_t ip)
{
	int left = 0, right = table_size - 1;
	struct route_table_entry *best_route = NULL;
	int mid = left + (right - left) / 2;

	while (left <= right)
	{
		u_int32_t mask = table[mid].mask;
		u_int32_t prefix = table[mid].prefix;

		if ((ip & mask) == (prefix & mask))
		{
			best_route = &table[mid];
			left = mid + 1;
		}
		else if ((ip & mask) < (prefix & mask))
			right = mid - 1;
		else
			left = mid + 1;
		mid = left + (right - left) / 2;
	}

	return best_route;
}

// Sends an ICMP packet with the given type and code.
void send_icmp_packet(int interface, struct ether_hdr *eth_hdr, struct ip_hdr *ip_hdr, int type, int code)
{
    // Get the MAC and IP address of the interface.
	in_addr_t interface_ip = inet_addr(get_interface_ip(interface));
	uint8_t *interface_mac = malloc(6 * sizeof(uint8_t));
	get_interface_mac(interface, interface_mac);

	struct ether_hdr *icmp_eth_hdr = malloc(ETHER_HDR_SIZE);
	struct ip_hdr *icmp_ip_hdr = malloc(IP_HDR_SIZE);
	struct icmp_hdr *icmp_icmp_hdr = malloc(ICMP_HDR_SIZE);

	// Create the ICMP packet.
	icmp_eth_hdr->ethr_type = htons(ETHERTYPE_IP);

    memcpy(icmp_eth_hdr->ethr_dhost, eth_hdr->ethr_shost, 6);
	memcpy(icmp_eth_hdr->ethr_shost, interface_mac, 6);

	// Create the IP header.
	icmp_ip_hdr->tos = 0;
    icmp_ip_hdr->frag = 0;
    icmp_ip_hdr->ver = 4;
    icmp_ip_hdr->ihl = 5;
    icmp_ip_hdr->id = 4;
    // all of the above - standard
	icmp_ip_hdr->tot_len = htons(IP_HDR_SIZE + ICMP_HDR_SIZE);
	icmp_ip_hdr->ttl = 64;
	icmp_ip_hdr->proto = ICMP_PROTOCOL;
	icmp_ip_hdr->checksum = 0;
	icmp_ip_hdr->checksum = checksum((uint16_t *)icmp_ip_hdr, IP_HDR_SIZE);
	icmp_ip_hdr->source_addr = interface_ip;
	icmp_ip_hdr->dest_addr = ip_hdr->source_addr;

	// Create the ICMP header.
	icmp_icmp_hdr->mtype = type;
	icmp_icmp_hdr->mcode = code;
	icmp_icmp_hdr->check = 0;
	icmp_icmp_hdr->check = checksum((uint16_t *)icmp_icmp_hdr, ICMP_HDR_SIZE);

	// Create the packet.
	char *icmp_packet = malloc(ETHER_HDR_SIZE + IP_HDR_SIZE + ICMP_HDR_SIZE);
	memcpy(icmp_packet, icmp_eth_hdr, ETHER_HDR_SIZE);
	memcpy(icmp_packet + ETHER_HDR_SIZE, icmp_ip_hdr, IP_HDR_SIZE);
	memcpy(icmp_packet + ETHER_HDR_SIZE + IP_HDR_SIZE, icmp_icmp_hdr, ICMP_HDR_SIZE);

	// Add the first 64 bits of the original packet.
	memcpy(icmp_packet + ETHER_HDR_SIZE + IP_HDR_SIZE + ICMP_HDR_SIZE,
		   ip_hdr + IP_HDR_SIZE, 64);

	send_to_link( ETHER_HDR_SIZE + IP_HDR_SIZE + ICMP_HDR_SIZE + 64, icmp_packet, interface);

	free(interface_mac);
	free(icmp_eth_hdr);
	free(icmp_ip_hdr);
	free(icmp_icmp_hdr);
	free(icmp_packet);
}

int main(int argc, char *argv[])
{
	char buf[MAX_PACKET_LEN];

	// Do not modify this line.
	init(argv + 2, argc - 2);

	// Initialize the routing table + sort by mask and prefix
	struct route_table_entry *r_table = malloc(sizeof(struct route_table_entry) * R_TABLE_MAX_ENTRIES);
	int r_table_size = read_rtable(argv[1], r_table);
	merge_sort(r_table, 0, r_table_size - 1);

	// Initialize the ARP table.
	struct arp_table_entry *arp_table = malloc(sizeof(struct arp_table_entry) * ARP_TABLE_MAX_ENTRIES);
	int arp_table_size = parse_arp_table(ARP_TABLE_FILE, arp_table);

	while (1)
	{
		size_t interface;
		size_t len;

		// interface = interface that received the packet
		interface = recv_from_any_link(buf, &len);
		DIE(interface < 0, "recv_from_any_links");

		struct ether_hdr *eth_hdr = (struct ether_hdr *)buf;
		// first step in the routing process -- check if the packet is valid lengthwise
		if (len < sizeof(struct ether_hdr))
		{
			fprintf(stderr, "Packet too short\n");
			continue;
		}

		uint8_t broadcast_mac[6] = BROADCAST_MAC_INIT;
		uint8_t *interface_mac = malloc(6 * sizeof(uint8_t));
		get_interface_mac(interface, interface_mac);

		// second step in the routing process -- check if the packet is destined for this router or is a broadcast
		if (memcmp(eth_hdr->ethr_dhost, interface_mac, 6) != 0 &&
			memcmp(eth_hdr->ethr_dhost, broadcast_mac, 6) != 0) {
			fprintf(stderr, "Packet is not destined for this router\n");
			continue;
		}

		in_addr_t interface_ip = inet_addr(get_interface_ip(interface));

		switch (ntohs(eth_hdr->ethr_type))
		{
		case ETHERTYPE_IP:
			struct ip_hdr *ip_hdr = (struct ip_hdr *)(buf + ETHER_HDR_SIZE);

			//checksum check
			uint16_t old_checksum = ip_hdr->checksum;
			ip_hdr->checksum = 0;
			uint16_t new_checksum = htons(checksum((uint16_t *)ip_hdr, IP_HDR_SIZE));

			if (old_checksum != new_checksum)
			{
				fprintf(stderr, "Checksums don't match\n");
				free(interface_mac);
				continue;
			}
			ip_hdr->checksum = new_checksum;

			if (ip_hdr->dest_addr == interface_ip)		// the packet is destined fot this router => no forwarding
			{
				if (ip_hdr->proto == ICMP_PROTOCOL)
				{
					fprintf(stderr, "Received ICMP packet\n");

					struct icmp_hdr *icmp_hdr = (struct icmp_hdr *)(buf + ETHER_HDR_SIZE + IP_HDR_SIZE);

					if (icmp_hdr->mtype == ICMP_ECHO_REQUEST)   // Received echo request => send back echo reply
					{	
                        // Swap the IP addresses
						uint32_t aux_ip = ip_hdr->source_addr;
						ip_hdr->source_addr = ip_hdr->dest_addr;
						ip_hdr->dest_addr = aux_ip;

                        // Swap the MAC addresses
                        memcpy(eth_hdr->ethr_dhost, interface_mac, 6);
						memcpy(eth_hdr->ethr_shost, eth_hdr->ethr_dhost, 6);
						
						icmp_hdr->check = 0;
						icmp_hdr->check = checksum((uint16_t *)icmp_hdr, ICMP_HDR_SIZE);
                        icmp_hdr->mtype = 0;

						send_to_link(ETHER_HDR_SIZE + IP_HDR_SIZE + ICMP_HDR_SIZE, buf, interface);
					}
				}
			}
			else
			{
				// Try to forward the packet
				if (ip_hdr->ttl <= 1)
				{
					fprintf(stderr, "Sending ICMP packet with type \"Time exceeded\"\n");
					send_icmp_packet(interface, eth_hdr, ip_hdr, ICMP_TIME_EXCEEDED, TIME_EXCEEDED_CODE);
					free(interface_mac);
					continue;
				}

				// Decrement ttl cause it's greater than 1
				ip_hdr->ttl--;

				// Find the best route to forward the packet
				struct route_table_entry *best_route = bin_search_route(r_table, r_table_size, ip_hdr->dest_addr);

				if (best_route == NULL)
				{
					fprintf(stderr, "Sending ICMP packet with type \"Destination ureachable\"\n");
					send_icmp_packet(interface, eth_hdr, ip_hdr, ICMP_DEST_UNREACHABLE, DEST_UNREACHABLE_CODE);
					free(interface_mac);
					continue;
				}

				// Update the IP checksum and send the packet
				uint16_t old_ttl = (uint16_t)(ip_hdr->ttl + 1);
				uint16_t new_ttl = (uint16_t) ip_hdr->ttl;
				ip_hdr->checksum = ~(~old_checksum + ~old_ttl + new_ttl) - 1;


				memcpy(eth_hdr->ethr_shost, interface_mac, 6);
				memcpy(eth_hdr->ethr_dhost, get_mac_from_arp_table(arp_table, arp_table_size, best_route->next_hop), 6);

				send_to_link(len, buf, best_route->interface);
			}
			free(interface_mac);
			break;

		case ETHERTYPE_ARP:
        {
            struct arp_hdr *arp_hdr = (struct arp_hdr *)(buf + ETHER_HDR_SIZE);

            if (ntohs(arp_hdr->opcode) == ARP_REQUEST)			// need to send back the ARP reply with the MAC address
            {
                // Create the ARP reply
                arp_hdr->opcode = htons(ARP_REPLY);
                                
                // swap IP addresses
                uint32_t aux_ip = arp_hdr->sprotoa;
                arp_hdr->sprotoa = arp_hdr->tprotoa;
                arp_hdr->tprotoa = aux_ip;

                //swap MAc addresses for both ehternet and ARP headers
                memcpy(eth_hdr->ethr_dhost, eth_hdr->ethr_shost, 6);
                memcpy(eth_hdr->ethr_shost, interface_mac, 6);
                memcpy(arp_hdr->thwa, arp_hdr->shwa, 6);
                memcpy(arp_hdr->shwa, interface_mac, 6);

                send_to_link(len, buf, interface);	
            }
            
            else if (ntohs(arp_hdr->opcode) == ARP_REPLY)
            {	// Arp reply destination: only the interface that sent the ARP request, not broadcast
                // Check if the ARP reply is for this router
                if (memcmp(arp_hdr->thwa, interface_mac, 6) != 0)
                {
                    fprintf(stderr, "ARP reply is not for this router\n");
                    free(interface_mac);
                    continue;
                }

                // Arp reply destination: only the interface that sent the ARP request, not broadcast
				// New ARP entry in local cache if it doesn't exist
				if (get_mac_from_arp_table(arp_table, arp_table_size, arp_hdr->sprotoa) == NULL)
				{
					// Add the new entry to the ARP table
					struct arp_table_entry new_entry;
					new_entry.ip = arp_hdr->sprotoa;
					memcpy(new_entry.mac, arp_hdr->shwa, 6);
					arp_table[arp_table_size] = new_entry;
					arp_table_size++;
				}
					
				// check the queue for packets that need to be sent to this MAC address
            }
        }
		default:
			break;
		}
	}

	free(r_table);
	free(arp_table);
}
