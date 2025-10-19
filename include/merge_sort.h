#ifndef MERGE_SORT_H
#define MERGE_SORT_H

#include "lib.h" // or wherever the struct is defined

// Compare function for sorting route table entries -- sort by prefix (masked) then by mask.
int compare_func(const void *a, const void *b)
{
	struct route_table_entry *entry1 = (struct route_table_entry *)a;
	struct route_table_entry *entry2 = (struct route_table_entry *)b;

	u_int32_t path1 = entry1->prefix & entry1->mask;
	u_int32_t path2 = entry2->prefix & entry2->mask;

	if (path1 != path2)
		return path1 - path2;

	return entry1->mask - entry2->mask;
}

// Merge function for merge sort.
void merge(struct route_table_entry *arr, int left, int mid, int right)
{
	int n1 = mid - left + 1;
	int n2 = right - mid;

	struct route_table_entry *L = malloc(sizeof(struct route_table_entry) * n1);
	struct route_table_entry *R = malloc(sizeof(struct route_table_entry) * n2);

	for (int i = 0; i < n1; i++)
		L[i] = arr[left + i];
	for (int j = 0; j < n2; j++)
		R[j] = arr[mid + 1 + j];

	int i = 0, j = 0, k = left;
	while (i < n1 && j < n2) {
		if (compare_func(&L[i], &R[j]) <= 0)
			arr[k++] = L[i++];
		else
			arr[k++] = R[j++];
	}

	while (i < n1)
		arr[k++] = L[i++];
	while (j < n2)
		arr[k++] = R[j++];

	free(L);
	free(R);
}

// Merge sort function for the routing table array.
void merge_sort(struct route_table_entry *arr, int left, int right)
{
	if (left < right) {
		int mid = left + (right - left) / 2;
		merge_sort(arr, left, mid);
		merge_sort(arr, mid + 1, right);
		merge(arr, left, mid, right);
	}
}

#endif // MERGE_SORT_H